#include "ContainerFormat.h"

#pragma comment(lib, "bcrypt.lib")

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <set>
#include <stdexcept>
#include <utility>

#include "Json/json.hpp"

namespace ContainerFormat
{
	namespace
	{
		template<class T>
		T Get(const std::span<const std::uint8_t> Data, const std::size_t Offset)
		{
			if (Offset > Data.size() || sizeof(T) > Data.size() - Offset)
				throw std::runtime_error("truncated container metadata");
			T Value;
			std::memcpy(&Value, Data.data() + Offset, sizeof(Value));
			return Value;
		}

		std::uint64_t ReadU40BE(const std::span<const std::uint8_t> Data, const std::size_t Offset)
		{
			if (Offset > Data.size() || 5 > Data.size() - Offset)
				throw std::runtime_error("truncated 40-bit big-endian integer");
			return (static_cast<std::uint64_t>(Data[Offset + 0]) << 32) |
			       (static_cast<std::uint64_t>(Data[Offset + 1]) << 24) |
			       (static_cast<std::uint64_t>(Data[Offset + 2]) << 16) |
			       (static_cast<std::uint64_t>(Data[Offset + 3]) << 8) |
			       static_cast<std::uint64_t>(Data[Offset + 4]);
		}

		std::uint64_t ReadU40LE(const std::span<const std::uint8_t> Data, const std::size_t Offset)
		{
			if (Offset > Data.size() || 5 > Data.size() - Offset)
				throw std::runtime_error("truncated 40-bit little-endian integer");
			return static_cast<std::uint64_t>(Data[Offset + 0]) |
			       (static_cast<std::uint64_t>(Data[Offset + 1]) << 8) |
			       (static_cast<std::uint64_t>(Data[Offset + 2]) << 16) |
			       (static_cast<std::uint64_t>(Data[Offset + 3]) << 24) |
			       (static_cast<std::uint64_t>(Data[Offset + 4]) << 32);
		}

		std::uint32_t ReadU24LE(const std::span<const std::uint8_t> Data, const std::size_t Offset)
		{
			if (Offset > Data.size() || 3 > Data.size() - Offset)
				throw std::runtime_error("truncated 24-bit little-endian integer");
			return static_cast<std::uint32_t>(Data[Offset + 0]) |
			       (static_cast<std::uint32_t>(Data[Offset + 1]) << 8) |
			       (static_cast<std::uint32_t>(Data[Offset + 2]) << 16);
		}

		std::string Utf16LeToUtf8(const std::uint8_t* Raw, const std::size_t CodeUnits)
		{
			if (CodeUnits == 0)
				return {};
			std::vector<wchar_t> Wide(CodeUnits);
			std::memcpy(Wide.data(), Raw, CodeUnits * sizeof(wchar_t));
			const int Needed = WideCharToMultiByte(
				CP_UTF8, 0, Wide.data(), static_cast<int>(CodeUnits), nullptr, 0, nullptr, nullptr);
			if (Needed <= 0)
				return {};
			std::string Out(static_cast<std::size_t>(Needed), '\0');
			WideCharToMultiByte(
				CP_UTF8, 0, Wide.data(), static_cast<int>(CodeUnits), Out.data(), Needed, nullptr, nullptr);
			return Out;
		}

		std::string ReadFString(const std::span<const std::uint8_t> Data, std::size_t& Pos, const bool bAllowEmpty = true)
		{
			const auto Len = Get<std::int32_t>(Data, Pos);
			Pos += 4;
			if (Len == 0)
			{
				if (!bAllowEmpty)
					throw std::runtime_error("empty FString");
				return {};
			}
			if (Len == (std::numeric_limits<std::int32_t>::min)())
				throw std::runtime_error("invalid FString length");

			if (Len > 0)
			{
				const auto ByteLen = static_cast<std::size_t>(Len);
				if (ByteLen > 1024 * 1024 || Pos > Data.size() || ByteLen > Data.size() - Pos)
					throw std::runtime_error("truncated ANSI FString");
				const char* Ptr = reinterpret_cast<const char*>(Data.data() + Pos);
				Pos += ByteLen;
				std::size_t TextLen = ByteLen;
				if (TextLen > 0 && Ptr[TextLen - 1] == '\0')
					--TextLen;
				return std::string(Ptr, TextLen);
			}
			else
			{
				const auto Units = static_cast<std::uint64_t>(-static_cast<std::int64_t>(Len));
				const auto ByteLen = Units * 2;
				if (ByteLen > 2 * 1024 * 1024 || Pos > Data.size() || ByteLen > Data.size() - Pos)
					throw std::runtime_error("truncated UTF-16 FString");
				const std::uint8_t* Ptr = Data.data() + Pos;
				Pos += static_cast<std::size_t>(ByteLen);
				std::size_t TextUnits = static_cast<std::size_t>(Units);
				if (TextUnits > 0 && Ptr[(TextUnits - 1) * 2] == 0 && Ptr[(TextUnits - 1) * 2 + 1] == 0)
					--TextUnits;
				return Utf16LeToUtf8(Ptr, TextUnits);
			}
		}

		std::string ReadFixedAsciiName(const std::span<const std::uint8_t> Data, const std::size_t Offset, const std::size_t MaxLen)
		{
			if (Offset > Data.size() || MaxLen > Data.size() - Offset)
				throw std::runtime_error("truncated compression method name");
			const char* Ptr = reinterpret_cast<const char*>(Data.data() + Offset);
			std::size_t Len = 0;
			while (Len < MaxLen && Ptr[Len] != '\0')
				++Len;
			return std::string(Ptr, Len);
		}

		std::uint64_t PakInlineHeaderSize(const std::uint32_t CompressionMethodIndex, const std::uint32_t BlockCount) noexcept
		{
			/* v8/v10/v11 FPakEntry inline header: Offset(8) + Size(8) + UncompressedSize(8) +
			 * CompressionMethodIndex(4) + Hash(20) + [NumBlocks(4) + Blocks(16*N)] + Flags(1) + BlockSize(4) */
			std::uint64_t Size = 53;
			if (CompressionMethodIndex != 0)
				Size += 4 + static_cast<std::uint64_t>(BlockCount) * 16;
			return Size;
		}

		ListingEntry ReadUnencodedPakEntry(
			const std::span<const std::uint8_t> Data,
			std::size_t& Pos,
			const bool bIncludePakBlocks)
		{
			ListingEntry Entry;
			const auto Offset = Get<std::int64_t>(Data, Pos); Pos += 8;
			const auto Size = Get<std::int64_t>(Data, Pos); Pos += 8;
			const auto UncompressedSize = Get<std::int64_t>(Data, Pos); Pos += 8;
			const auto CompressionMethodIndex = Get<std::uint32_t>(Data, Pos); Pos += 4;
			if (Pos > Data.size() || 20 > Data.size() - Pos)
				throw std::runtime_error("truncated pak entry hash");
			Pos += 20; /* SHA1 */

			if (Offset < 0 || Size < 0 || UncompressedSize < 0)
				throw std::runtime_error("negative pak entry offset/size");

			Entry.Offset = static_cast<std::uint64_t>(Offset);
			Entry.Size = static_cast<std::uint64_t>(Size);
			Entry.UncompressedSize = static_cast<std::uint64_t>(UncompressedSize);
			Entry.Codec = CompressionMethodIndex;

			if (CompressionMethodIndex != 0)
			{
				const auto NumBlocks = Get<std::int32_t>(Data, Pos); Pos += 4;
				if (NumBlocks < 0 || static_cast<std::uint32_t>(NumBlocks) > MaxEntries)
					throw std::runtime_error("invalid pak compression block count");
				Entry.BlockCount = static_cast<std::uint32_t>(NumBlocks);
				const std::uint64_t BlockBytes = static_cast<std::uint64_t>(Entry.BlockCount) * 16;
				if (Pos > Data.size() || BlockBytes > Data.size() - Pos)
					throw std::runtime_error("truncated pak compression blocks");
				if (bIncludePakBlocks)
				{
					Entry.PakBlocks.reserve(Entry.BlockCount);
					for (std::uint32_t i = 0; i < Entry.BlockCount; ++i)
					{
						const auto Start = Get<std::int64_t>(Data, Pos); Pos += 8;
						const auto End = Get<std::int64_t>(Data, Pos); Pos += 8;
						if (Start < 0 || End < Start)
							throw std::runtime_error("invalid pak compression block range");
						Entry.PakBlocks.push_back({ static_cast<std::uint64_t>(Start), static_cast<std::uint64_t>(End) });
					}
				}
				else
				{
					Pos += static_cast<std::size_t>(BlockBytes);
				}
			}

			const auto Flags = Get<std::uint8_t>(Data, Pos); Pos += 1;
			Entry.bEncrypted = (Flags & 0x01) != 0;
			Entry.bDeleted = (Flags & 0x02) != 0;
			Entry.CompressionBlockSize = Get<std::uint32_t>(Data, Pos); Pos += 4;
			return Entry;
		}

		ListingEntry DecodeEncodedPakEntry(
			const std::span<const std::uint8_t> Encoded,
			const std::size_t AtOffset,
			const bool bIncludePakBlocks)
		{
			std::size_t Pos = AtOffset;
			const auto Flags = Get<std::uint32_t>(Encoded, Pos); Pos += 4;

			std::uint32_t CompressionBlockSize = 0;
			if ((Flags & 0x3Fu) == 0x3Fu)
			{
				CompressionBlockSize = Get<std::uint32_t>(Encoded, Pos);
				Pos += 4;
			}
			else
			{
				CompressionBlockSize = (Flags & 0x3Fu) << 11;
			}

			const std::uint32_t CompressionMethodIndex = (Flags >> 23) & 0x3Fu;
			const bool bIsOffset32BitSafe = (Flags & (1u << 31)) != 0;
			const std::uint64_t Offset = bIsOffset32BitSafe
				? static_cast<std::uint64_t>(Get<std::uint32_t>(Encoded, Pos))
				: static_cast<std::uint64_t>(Get<std::int64_t>(Encoded, Pos));
			Pos += bIsOffset32BitSafe ? 4 : 8;

			const bool bIsUncompressedSize32BitSafe = (Flags & (1u << 30)) != 0;
			const std::uint64_t UncompressedSize = bIsUncompressedSize32BitSafe
				? static_cast<std::uint64_t>(Get<std::uint32_t>(Encoded, Pos))
				: static_cast<std::uint64_t>(Get<std::int64_t>(Encoded, Pos));
			Pos += bIsUncompressedSize32BitSafe ? 4 : 8;

			std::uint64_t Size = UncompressedSize;
			if (CompressionMethodIndex != 0)
			{
				const bool bIsSize32BitSafe = (Flags & (1u << 29)) != 0;
				Size = bIsSize32BitSafe
					? static_cast<std::uint64_t>(Get<std::uint32_t>(Encoded, Pos))
					: static_cast<std::uint64_t>(Get<std::int64_t>(Encoded, Pos));
				Pos += bIsSize32BitSafe ? 4 : 8;
			}

			const bool bEncrypted = (Flags & (1u << 22)) != 0;
			const std::uint32_t BlockCount = (Flags >> 6) & 0xFFFFu;

			ListingEntry Entry;
			Entry.Offset = Offset;
			Entry.Size = Size;
			Entry.UncompressedSize = UncompressedSize;
			Entry.Codec = CompressionMethodIndex;
			Entry.BlockCount = BlockCount;
			Entry.bEncrypted = bEncrypted;
			Entry.CompressionBlockSize = (CompressionBlockSize == 0 && BlockCount == 1)
				? static_cast<std::uint32_t>((std::min<std::uint64_t>)(UncompressedSize, 0xFFFFFFFFULL))
				: CompressionBlockSize;

			if (BlockCount > 0)
			{
				if (BlockCount == 1 && !bEncrypted)
				{
					if (bIncludePakBlocks)
					{
						const std::uint64_t Base = PakInlineHeaderSize(CompressionMethodIndex, 1);
						Entry.PakBlocks.push_back({ Base, Base + Size });
					}
				}
				else
				{
					const std::uint64_t BytesNeeded = static_cast<std::uint64_t>(BlockCount) * 4;
					if (Pos > Encoded.size() || BytesNeeded > Encoded.size() - Pos)
						throw std::runtime_error("truncated encoded pak block sizes");
					if (bIncludePakBlocks)
					{
						Entry.PakBlocks.reserve(BlockCount);
						std::uint64_t Cur = PakInlineHeaderSize(CompressionMethodIndex, BlockCount);
						for (std::uint32_t i = 0; i < BlockCount; ++i)
						{
							const std::uint32_t BlockLen = Get<std::uint32_t>(Encoded, Pos);
							Pos += 4;
							Entry.PakBlocks.push_back({ Cur, Cur + BlockLen });
							Cur += bEncrypted ? ((static_cast<std::uint64_t>(BlockLen) + 15ULL) & ~15ULL) : static_cast<std::uint64_t>(BlockLen);
						}
					}
					else
					{
						Pos += static_cast<std::size_t>(BytesNeeded);
					}
				}
			}

			return Entry;
		}

		ParsedListing ParsePakListing(
			const Container& C,
			const Key* OptionalKey,
			CryptoContext& Crypto,
			const std::span<const std::uint8_t> IndexBytes,
			const bool bIncludePakBlocks)
		{
			ParsedListing Out;
			std::size_t Pos = 0;
			Out.MountPoint = ReadFString(IndexBytes, Pos, true);
			const auto NumEntries = Get<std::int32_t>(IndexBytes, Pos); Pos += 4;
			if (NumEntries < 0 || static_cast<std::uint32_t>(NumEntries) > MaxEntries)
				throw std::runtime_error("invalid pak entry count");

			if (C.Version == 8)
			{
				Out.Entries.reserve(static_cast<std::size_t>(NumEntries));
				for (std::int32_t i = 0; i < NumEntries; ++i)
				{
					const std::string Filename = ReadFString(IndexBytes, Pos, true);
					ListingEntry Entry = ReadUnencodedPakEntry(IndexBytes, Pos, bIncludePakBlocks);
					Entry.Path = NormalizeMountAndPath(Out.MountPoint, Filename);
					Out.Entries.push_back(std::move(Entry));
				}
				Out.TotalChunks = static_cast<std::uint32_t>(Out.Entries.size());
				return Out;
			}

			/* Version 10 / 11 primary index */
			(void)Get<std::uint64_t>(IndexBytes, Pos); Pos += 8; /* PathHashSeed */

			const auto HasPathHashIndex = Get<std::int32_t>(IndexBytes, Pos); Pos += 4;
			if (HasPathHashIndex != 0)
			{
				(void)Get<std::int64_t>(IndexBytes, Pos); Pos += 8;
				(void)Get<std::int64_t>(IndexBytes, Pos); Pos += 8;
				if (Pos > IndexBytes.size() || 20 > IndexBytes.size() - Pos)
					throw std::runtime_error("truncated pak PathHashIndex metadata");
				Pos += 20;
			}

			const auto HasFullDirectoryIndex = Get<std::int32_t>(IndexBytes, Pos); Pos += 4;
			std::int64_t FullDirOffset = 0;
			std::int64_t FullDirSize = 0;
			std::array<std::uint8_t, 20> FullDirHash{};
			if (HasFullDirectoryIndex != 0)
			{
				FullDirOffset = Get<std::int64_t>(IndexBytes, Pos); Pos += 8;
				FullDirSize = Get<std::int64_t>(IndexBytes, Pos); Pos += 8;
				if (Pos > IndexBytes.size() || 20 > IndexBytes.size() - Pos)
					throw std::runtime_error("truncated pak FullDirectoryIndex metadata");
				std::memcpy(FullDirHash.data(), IndexBytes.data() + Pos, 20);
				Pos += 20;
			}

			const auto EncodedSize = Get<std::int32_t>(IndexBytes, Pos); Pos += 4;
			if (EncodedSize < 0 || static_cast<std::size_t>(EncodedSize) > IndexBytes.size() - Pos)
				throw std::runtime_error("truncated EncodedPakEntries buffer");
			const std::span<const std::uint8_t> EncodedEntries = IndexBytes.subspan(Pos, static_cast<std::size_t>(EncodedSize));
			Pos += static_cast<std::size_t>(EncodedSize);

			const auto FallbackFilesNum = Get<std::int32_t>(IndexBytes, Pos); Pos += 4;
			if (FallbackFilesNum < 0 || static_cast<std::uint32_t>(FallbackFilesNum) > MaxEntries)
				throw std::runtime_error("invalid pak fallback Files count");
			std::vector<ListingEntry> FallbackFiles;
			FallbackFiles.reserve(static_cast<std::size_t>(FallbackFilesNum));
			for (std::int32_t i = 0; i < FallbackFilesNum; ++i)
				FallbackFiles.push_back(ReadUnencodedPakEntry(IndexBytes, Pos, bIncludePakBlocks));

			if (HasFullDirectoryIndex == 0 || FullDirSize <= 0)
			{
				Out.TotalChunks = static_cast<std::uint32_t>(NumEntries);
				Out.Error = "pak v10/v11 primary index does not include FullDirectoryIndex";
				return Out;
			}

			if (FullDirOffset < 0 || static_cast<std::uint64_t>(FullDirSize) > MaxIndex)
				throw std::runtime_error("invalid FullDirectoryIndex range");

			const std::uint64_t ReadSize = C.bEncrypted
				? ((static_cast<std::uint64_t>(FullDirSize) + 15ULL) & ~15ULL)
				: static_cast<std::uint64_t>(FullDirSize);
			Bytes FullDirBuf = ReadFileRange(C.Path, static_cast<std::uint64_t>(FullDirOffset), ReadSize, C.FileSize);
			if (C.bEncrypted)
			{
				if (!OptionalKey)
					throw std::runtime_error("missing key for FullDirectoryIndex");
				Crypto.DecryptAesEcbInPlace(FullDirBuf, *OptionalKey);
			}
			const auto FullDirSpan = std::span<const std::uint8_t>(FullDirBuf).first(static_cast<std::size_t>(FullDirSize));
			if (Crypto.Sha1(FullDirSpan) != FullDirHash)
				throw std::runtime_error("pak FullDirectoryIndex SHA1 mismatch");

			std::size_t DirPos = 0;
			const auto DirCount = Get<std::int32_t>(FullDirSpan, DirPos); DirPos += 4;
			if (DirCount < 0 || static_cast<std::uint32_t>(DirCount) > MaxEntries)
				throw std::runtime_error("invalid FullDirectoryIndex directory count");

			Out.Entries.reserve(static_cast<std::size_t>(NumEntries));
			for (std::int32_t d = 0; d < DirCount; ++d)
			{
				const std::string DirName = ReadFString(FullDirSpan, DirPos, true);
				const auto FileCount = Get<std::int32_t>(FullDirSpan, DirPos); DirPos += 4;
				if (FileCount < 0 || static_cast<std::uint32_t>(FileCount) > MaxEntries)
					throw std::runtime_error("invalid FullDirectoryIndex file count");

				for (std::int32_t f = 0; f < FileCount; ++f)
				{
					const std::string FileName = ReadFString(FullDirSpan, DirPos, true);
					const auto Location = Get<std::int32_t>(FullDirSpan, DirPos); DirPos += 4;

					if (Location == (std::numeric_limits<std::int32_t>::min)())
						continue;

					ListingEntry Entry;
					if (Location >= 0)
					{
						Entry = DecodeEncodedPakEntry(EncodedEntries, static_cast<std::size_t>(Location), bIncludePakBlocks);
					}
					else
					{
						const std::int64_t ListIdx = -static_cast<std::int64_t>(Location) - 1;
						if (ListIdx < 0 || static_cast<std::size_t>(ListIdx) >= FallbackFiles.size())
							throw std::runtime_error("pak FullDirectoryIndex fallback entry index out of range");
						Entry = FallbackFiles[static_cast<std::size_t>(ListIdx)];
					}

					std::string Combined = DirName;
					if (!Combined.empty() && Combined.back() != '/' && Combined.back() != '\\')
						Combined += '/';
					Combined += FileName;
					Entry.Path = NormalizeMountAndPath(Out.MountPoint, Combined);
					Out.Entries.push_back(std::move(Entry));
				}
			}

			Out.TotalChunks = static_cast<std::uint32_t>(NumEntries);
			return Out;
		}

		ParsedListing ParseIoStoreListing(
			const Container& C,
			const std::span<const std::uint8_t> DirData)
		{
			ParsedListing Out;
			Out.TotalChunks = C.Entries;

			if (DirData.empty())
				return Out;

			std::size_t Pos = 0;
			Out.MountPoint = ReadFString(DirData, Pos, false);

			const auto DirCount = Get<std::uint32_t>(DirData, Pos); Pos += 4;
			const std::size_t DirTableAt = Pos;
			if (DirCount == 0 || DirCount > MaxEntries || static_cast<std::uint64_t>(DirCount) * 16 > DirData.size() - Pos)
				throw std::runtime_error("invalid IoStore directory table");
			Pos += static_cast<std::size_t>(DirCount) * 16;

			const auto FileCount = Get<std::uint32_t>(DirData, Pos); Pos += 4;
			const std::size_t FileTableAt = Pos;
			if (FileCount > MaxEntries || static_cast<std::uint64_t>(FileCount) * 12 > DirData.size() - Pos)
				throw std::runtime_error("invalid IoStore file table");
			Pos += static_cast<std::size_t>(FileCount) * 12;

			const auto NameCount = Get<std::uint32_t>(DirData, Pos); Pos += 4;
			if (NameCount > MaxEntries)
				throw std::runtime_error("invalid IoStore name count");
			std::vector<std::string> Names;
			Names.reserve(NameCount);
			for (std::uint32_t i = 0; i < NameCount; ++i)
				Names.push_back(ReadFString(DirData, Pos, false));

			/* Read ChunkIds, ChunkOffsetLengths, and CompressionBlocks from .utoc in one pass each. */
			const Bytes ChunkIdsBuf = C.Entries
				? ReadFileRange(C.Path, C.ChunkIdsOffset, static_cast<std::uint64_t>(C.Entries) * 12, C.FileSize, 256ULL * 1024 * 1024)
				: Bytes{};
			const Bytes OffsetLengthsBuf = C.Entries
				? ReadFileRange(C.Path, C.ChunkOffsetLengthsOffset, static_cast<std::uint64_t>(C.Entries) * 10, C.FileSize, 256ULL * 1024 * 1024)
				: Bytes{};
			const std::vector<IoCompressedBlock> Blocks = ReadIoCompressionBlocks(C);

			Out.Entries.reserve(FileCount);

			struct DirFrame
			{
				std::uint32_t DirIndex;
				std::string Prefix;
			};
			std::vector<DirFrame> Stack;
			std::vector<std::uint8_t> DirVisited(DirCount, 0);
			std::vector<std::uint8_t> FileVisited(FileCount, 0);

			Stack.push_back({ 0, {} });
			DirVisited[0] = 1;

			while (!Stack.empty())
			{
				DirFrame Cur = std::move(Stack.back());
				Stack.pop_back();

				const std::size_t EntryPos = DirTableAt + static_cast<std::size_t>(Cur.DirIndex) * 16;
				const std::uint32_t NameIdx = Get<std::uint32_t>(DirData, EntryPos);
				const std::uint32_t FirstChild = Get<std::uint32_t>(DirData, EntryPos + 4);
				const std::uint32_t FirstFile = Get<std::uint32_t>(DirData, EntryPos + 12);

				std::string DirPath = Cur.Prefix;
				if (NameIdx != kNoIndex)
				{
					if (NameIdx >= NameCount)
						throw std::runtime_error("IoStore directory name index out of range");
					if (!DirPath.empty() && DirPath.back() != '/')
						DirPath += '/';
					DirPath += Names[NameIdx];
				}

				/* Walk files in this directory */
				std::uint32_t FileIdx = FirstFile;
				while (FileIdx != kNoIndex)
				{
					if (FileIdx >= FileCount || FileVisited[FileIdx])
						break;
					FileVisited[FileIdx] = 1;

					const std::size_t FPos = FileTableAt + static_cast<std::size_t>(FileIdx) * 12;
					const std::uint32_t FNameIdx = Get<std::uint32_t>(DirData, FPos);
					const std::uint32_t NextFile = Get<std::uint32_t>(DirData, FPos + 4);
					const std::uint32_t TocIndex = Get<std::uint32_t>(DirData, FPos + 8);

					if (FNameIdx >= NameCount || TocIndex >= C.Entries)
						throw std::runtime_error("IoStore file entry references invalid name or chunk");

					std::string RelPath = DirPath;
					if (!RelPath.empty() && RelPath.back() != '/')
						RelPath += '/';
					RelPath += Names[FNameIdx];

					ListingEntry Entry;
					Entry.Path = NormalizeMountAndPath(Out.MountPoint, RelPath);
					Entry.TocIndex = TocIndex;
					Entry.bEncrypted = C.bEncrypted;
					Entry.bHasChunkId = true;
					std::memcpy(Entry.ChunkId.data(), ChunkIdsBuf.data() + static_cast<std::size_t>(TocIndex) * 12, 12);

					const std::size_t OlPos = static_cast<std::size_t>(TocIndex) * 10;
					const std::uint64_t VirtualOffset = ReadU40BE(OffsetLengthsBuf, OlPos);
					const std::uint64_t UncompressedLen = ReadU40BE(OffsetLengthsBuf, OlPos + 5);
					Entry.VirtualOffset = VirtualOffset;
					Entry.UncompressedSize = UncompressedLen;

					if (UncompressedLen > 0 && C.CompressionBlockSize > 0 && !Blocks.empty())
					{
						const std::uint64_t FirstBlk64 = VirtualOffset / C.CompressionBlockSize;
						const std::uint64_t LastBlk64 = (VirtualOffset + UncompressedLen - 1ULL) / C.CompressionBlockSize;
						if (FirstBlk64 < Blocks.size() && LastBlk64 < Blocks.size())
						{
							Entry.FirstBlock = static_cast<std::uint32_t>(FirstBlk64);
							Entry.BlockCount = static_cast<std::uint32_t>(LastBlk64 - FirstBlk64 + 1ULL);

							const auto& FirstBlockObj = Blocks[static_cast<std::size_t>(FirstBlk64)];
							if (C.PartitionCount > 1 && C.PartitionSize > 0)
							{
								Entry.Partition = static_cast<std::uint32_t>(FirstBlockObj.Offset / C.PartitionSize);
								Entry.Offset = FirstBlockObj.Offset % C.PartitionSize;
							}
							else
							{
								Entry.Partition = 0;
								Entry.Offset = FirstBlockObj.Offset;
							}

							std::uint64_t TotalCompressed = 0;
							std::uint32_t PrimaryCodec = 0;
							for (std::uint64_t b = FirstBlk64; b <= LastBlk64; ++b)
							{
								const auto& Blk = Blocks[static_cast<std::size_t>(b)];
								TotalCompressed += Blk.CompressedSize;
								if (PrimaryCodec == 0 && Blk.CompressionMethodIndex != 0)
									PrimaryCodec = Blk.CompressionMethodIndex;
							}
							Entry.Size = TotalCompressed;
							Entry.Codec = PrimaryCodec;
						}
					}

					Out.Entries.push_back(std::move(Entry));
					FileIdx = NextFile;
				}

				/* Collect child directories in sibling order, push reversed so DFS preserves order */
				std::vector<std::uint32_t> Children;
				std::uint32_t ChildIdx = FirstChild;
				while (ChildIdx != kNoIndex)
				{
					if (ChildIdx >= DirCount || DirVisited[ChildIdx])
						break;
					DirVisited[ChildIdx] = 1;
					Children.push_back(ChildIdx);
					const std::size_t CPos = DirTableAt + static_cast<std::size_t>(ChildIdx) * 16;
					ChildIdx = Get<std::uint32_t>(DirData, CPos + 8);
				}
				for (auto It = Children.rbegin(); It != Children.rend(); ++It)
					Stack.push_back({ *It, DirPath });
			}

			return Out;
		}
	}

	/* --------------------------------------------------------------------- */
	/* CryptoContext                                                         */
	/* --------------------------------------------------------------------- */

	CryptoContext::~CryptoContext()
	{
		for (auto& [K, Handle] : KeyCache_)
		{
			if (Handle)
				BCryptDestroyKey(Handle);
		}
		KeyCache_.clear();
		if (AesAlg_)
			BCryptCloseAlgorithmProvider(AesAlg_, 0);
		if (Sha1Alg_)
			BCryptCloseAlgorithmProvider(Sha1Alg_, 0);
	}

	void CryptoContext::EnsureAes()
	{
		if (AesAlg_)
			return;
		if (BCryptOpenAlgorithmProvider(&AesAlg_, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0)
			throw std::runtime_error("Windows AES crypto provider unavailable");
		if (BCryptSetProperty(
				AesAlg_,
				BCRYPT_CHAINING_MODE,
				reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
				sizeof(BCRYPT_CHAIN_MODE_ECB),
				0) < 0)
		{
			BCryptCloseAlgorithmProvider(AesAlg_, 0);
			AesAlg_ = nullptr;
			throw std::runtime_error("cannot initialize AES-256 ECB mode");
		}
	}

	void CryptoContext::EnsureSha1()
	{
		if (Sha1Alg_)
			return;
		if (BCryptOpenAlgorithmProvider(&Sha1Alg_, BCRYPT_SHA1_ALGORITHM, nullptr, 0) < 0)
			throw std::runtime_error("Windows SHA1 crypto provider unavailable");
	}

	BCRYPT_KEY_HANDLE CryptoContext::GetKeyHandle(const Key& Value)
	{
		EnsureAes();
		const auto It = KeyCache_.find(Value);
		if (It != KeyCache_.end())
			return It->second;

		BCRYPT_KEY_HANDLE Handle = nullptr;
		if (BCryptGenerateSymmetricKey(
				AesAlg_,
				&Handle,
				nullptr,
				0,
				const_cast<PUCHAR>(Value.data()),
				static_cast<ULONG>(Value.size()),
				0) < 0)
		{
			throw std::runtime_error("cannot initialize AES-256 key");
		}
		KeyCache_.emplace(Value, Handle);
		return Handle;
	}

	void CryptoContext::DecryptAesEcbInPlace(const std::span<std::uint8_t> Data, const Key& Value)
	{
		if (Data.empty() || (Data.size() % 16) != 0)
			throw std::runtime_error("invalid AES block size");
		BCRYPT_KEY_HANDLE Handle = GetKeyHandle(Value);
		ULONG Written = 0;
		if (BCryptDecrypt(
				Handle,
				Data.data(),
				static_cast<ULONG>(Data.size()),
				nullptr,
				nullptr,
				0,
				Data.data(),
				static_cast<ULONG>(Data.size()),
				&Written,
				0) < 0 ||
			Written != Data.size())
		{
			throw std::runtime_error("AES decryption failed");
		}
	}

	void CryptoContext::EncryptAesEcbInPlace(const std::span<std::uint8_t> Data, const Key& Value)
	{
		if (Data.empty() || (Data.size() % 16) != 0)
			throw std::runtime_error("invalid AES block size");
		BCRYPT_KEY_HANDLE Handle = GetKeyHandle(Value);
		ULONG Written = 0;
		if (BCryptEncrypt(
				Handle,
				Data.data(),
				static_cast<ULONG>(Data.size()),
				nullptr,
				nullptr,
				0,
				Data.data(),
				static_cast<ULONG>(Data.size()),
				&Written,
				0) < 0 ||
			Written != Data.size())
		{
			throw std::runtime_error("AES encryption failed");
		}
	}

	std::array<std::uint8_t, 20> CryptoContext::Sha1(const std::span<const std::uint8_t> Data)
	{
		EnsureSha1();
		std::array<std::uint8_t, 20> Hash{};
		if (BCryptHash(
				Sha1Alg_,
				nullptr,
				0,
				const_cast<PUCHAR>(Data.data()),
				static_cast<ULONG>(Data.size()),
				Hash.data(),
				static_cast<ULONG>(Hash.size())) < 0)
		{
			throw std::runtime_error("cannot hash container index");
		}
		return Hash;
	}

	/* --------------------------------------------------------------------- */
	/* Text / path helpers                                                   */
	/* --------------------------------------------------------------------- */

	int HexNibble(const char Ch) noexcept
	{
		if (Ch >= '0' && Ch <= '9') return Ch - '0';
		if (Ch >= 'a' && Ch <= 'f') return Ch - 'a' + 10;
		if (Ch >= 'A' && Ch <= 'F') return Ch - 'A' + 10;
		return -1;
	}

	std::string PathText(const std::filesystem::path& Path)
	{
		const auto Value = Path.u8string();
		return { reinterpret_cast<const char*>(Value.data()), Value.size() };
	}

	std::string GuidText(const Guid& Id)
	{
		constexpr char Hex[] = "0123456789ABCDEF";
		std::string Out;
		Out.reserve(32);
		for (std::size_t Word = 0; Word < 4; ++Word)
		{
			for (int Byte = 3; Byte >= 0; --Byte)
			{
				const auto Ch = Id[Word * 4 + Byte];
				Out += Hex[Ch >> 4];
				Out += Hex[Ch & 15];
			}
		}
		return Out;
	}

	std::string KeyText(const Key& Value)
	{
		constexpr char Hex[] = "0123456789ABCDEF";
		std::string Out = "0x";
		Out.reserve(66);
		for (const auto Ch : Value)
		{
			Out += Hex[Ch >> 4];
			Out += Hex[Ch & 15];
		}
		return Out;
	}

	std::string HexBytes(const std::span<const std::uint8_t> Data)
	{
		constexpr char Hex[] = "0123456789ABCDEF";
		std::string Out;
		Out.reserve(Data.size() * 2);
		for (const auto Ch : Data)
		{
			Out += Hex[Ch >> 4];
			Out += Hex[Ch & 15];
		}
		return Out;
	}

	const char* StateId(const State Status) noexcept
	{
		switch (Status)
		{
		case State::Unencrypted: return "unencrypted";
		case State::Missing: return "missing_key";
		case State::Available: return "key_available_unverified";
		case State::Verified: return "verified";
		case State::InvalidKey: return "key_validation_failed";
		default: return "read_or_format_error";
		}
	}

	std::string QuoteJson(const std::string_view Text)
	{
		constexpr char Hex[] = "0123456789abcdef";
		std::string Out;
		Out.reserve(Text.size() + 2);
		Out += '"';
		for (const unsigned char Ch : Text)
		{
			if (Ch == '"' || Ch == '\\')
			{
				Out += '\\';
				Out += static_cast<char>(Ch);
			}
			else if (Ch == '\n')
			{
				Out += "\\n";
			}
			else if (Ch == '\r')
			{
				Out += "\\r";
			}
			else if (Ch == '\t')
			{
				Out += "\\t";
			}
			else if (Ch < 32)
			{
				Out += "\\u00";
				Out += Hex[Ch >> 4];
				Out += Hex[Ch & 15];
			}
			else
			{
				Out += static_cast<char>(Ch);
			}
		}
		Out += '"';
		return Out;
	}

	std::string CsvCell(const std::string_view Text)
	{
		std::string Out = "\"";
		for (const char Ch : Text)
		{
			if (Ch == '"')
				Out += '"';
			Out += Ch;
		}
		return Out + '"';
	}

	std::string UtcTimestampNow()
	{
		SYSTEMTIME Utc{};
		GetSystemTime(&Utc);
		char Timestamp[32]{};
		std::snprintf(
			Timestamp,
			sizeof(Timestamp),
			"%04u-%02u-%02uT%02u:%02u:%02uZ",
			Utc.wYear,
			Utc.wMonth,
			Utc.wDay,
			Utc.wHour,
			Utc.wMinute,
			Utc.wSecond);
		return Timestamp;
	}

	std::string NormalizeRelativePath(const std::string_view Path)
	{
		std::vector<std::string_view> Parts;
		std::size_t Start = 0;
		while (Start < Path.size())
		{
			while (Start < Path.size() && (Path[Start] == '/' || Path[Start] == '\\'))
				++Start;
			if (Start >= Path.size())
				break;
			std::size_t End = Start;
			while (End < Path.size() && Path[End] != '/' && Path[End] != '\\')
				++End;
			const std::string_view Segment = Path.substr(Start, End - Start);
			if (Segment == ".")
			{
				/* skip */
			}
			else if (Segment == "..")
			{
				if (!Parts.empty())
					Parts.pop_back();
			}
			else
			{
				Parts.push_back(Segment);
			}
			Start = End;
		}

		std::string Out;
		for (std::size_t i = 0; i < Parts.size(); ++i)
		{
			if (i > 0)
				Out += '/';
			Out.append(Parts[i]);
		}
		return Out;
	}

	std::string NormalizeMountAndPath(const std::string_view MountPoint, const std::string_view RelativePath)
	{
		std::string Joined;
		Joined.reserve(MountPoint.size() + RelativePath.size() + 1);
		Joined.append(MountPoint);
		if (!Joined.empty() && Joined.back() != '/' && Joined.back() != '\\')
			Joined += '/';
		Joined.append(RelativePath);
		return NormalizeRelativePath(Joined);
	}

	bool WriteTextFileAtomic(const std::filesystem::path& Path, const std::string& Text)
	{
		std::error_code Ec;
		if (!Path.parent_path().empty())
			std::filesystem::create_directories(Path.parent_path(), Ec);

		std::filesystem::path Temp = Path;
		Temp += L".tmp";

		{
			std::ofstream Stream(Temp, std::ios::binary | std::ios::trunc);
			if (!Stream)
				return false;
			Stream.write(Text.data(), static_cast<std::streamsize>(Text.size()));
			if (!Stream)
				return false;
		}

		if (!MoveFileExW(Temp.c_str(), Path.c_str(), MOVEFILE_REPLACE_EXISTING))
		{
			DeleteFileW(Temp.c_str());
			return false;
		}
		return true;
	}

	/* --------------------------------------------------------------------- */
	/* File / key I/O                                                        */
	/* --------------------------------------------------------------------- */

	Bytes ReadFileRange(
		const std::filesystem::path& Path,
		const std::uint64_t At,
		const std::uint64_t Size,
		const std::uint64_t FileSize,
		const std::uint64_t MaxSize)
	{
		if (Size > MaxSize || At > FileSize || Size > FileSize - At)
			throw std::runtime_error("container read range is outside the file or exceeds limit");
		std::ifstream Stream(Path, std::ios::binary);
		if (!Stream)
			throw std::runtime_error("cannot open container");
		Stream.seekg(static_cast<std::streamoff>(At));
		Bytes Result(static_cast<std::size_t>(Size));
		if (Size && !Stream.read(reinterpret_cast<char*>(Result.data()), static_cast<std::streamsize>(Size)))
			throw std::runtime_error("cannot read container data");
		return Result;
	}

	KeyMap ReadSavedKeys(const std::filesystem::path& File)
	{
		KeyMap Result;
		try
		{
			std::ifstream Stream(File, std::ios::binary);
			if (!Stream)
				return Result;
			nlohmann::json Document;
			Stream >> Document;
			if (!Document.is_object())
				return Result;

			for (const auto& [IdText, Value] : Document.items())
			{
				if (IdText.size() != 32 || !Value.is_string())
					continue;
				const std::string ValueText = Value.get<std::string>();
				if (ValueText.size() != 66 || ValueText[0] != '0' ||
					(ValueText[1] != 'x' && ValueText[1] != 'X'))
					continue;

				Guid Id{};
				bool bValid = true;
				for (std::size_t Word = 0; Word < 4 && bValid; ++Word)
				{
					std::uint32_t Number = 0;
					for (int Digit = 0; Digit < 8; ++Digit)
					{
						const int Nibble = HexNibble(IdText[Word * 8 + Digit]);
						if (Nibble < 0)
						{
							bValid = false;
							break;
						}
						Number = (Number << 4) | static_cast<std::uint32_t>(Nibble);
					}
					std::memcpy(Id.data() + Word * 4, &Number, sizeof(Number));
				}

				Key ValueKey{};
				for (std::size_t Byte = 0; Byte < ValueKey.size() && bValid; ++Byte)
				{
					const int Hi = HexNibble(ValueText[2 + Byte * 2]);
					const int Lo = HexNibble(ValueText[3 + Byte * 2]);
					if (Hi < 0 || Lo < 0)
					{
						bValid = false;
						break;
					}
					ValueKey[Byte] = static_cast<std::uint8_t>((Hi << 4) | Lo);
				}

				if (bValid)
					Result.emplace(Id, ValueKey);
			}
		}
		catch (...)
		{
		}
		return Result;
	}

	std::string FormatKeysJson(const KeyMap& Keys)
	{
		std::string Out = "{\n";
		bool bFirst = true;
		for (const auto& [Id, Value] : Keys)
		{
			if (!bFirst)
				Out += ",\n";
			bFirst = false;
			Out += "  " + QuoteJson(GuidText(Id)) + ": " + QuoteJson(KeyText(Value));
		}
		return Out + "\n}\n";
	}

	/* --------------------------------------------------------------------- */
	/* Container inspection / validation / parsing                           */
	/* --------------------------------------------------------------------- */

	Container InspectContainer(const std::filesystem::path& Path)
	{
		Container C;
		C.Path = Path;
		C.FileSize = std::filesystem::file_size(Path);
		C.CompressionMethods.push_back("None");

		auto Extension = Path.extension().wstring();
		std::transform(Extension.begin(), Extension.end(), Extension.begin(), ::towlower);
		C.bPak = Extension == L".pak";

		if (C.bPak)
		{
			if (C.FileSize < 221)
				throw std::runtime_error("truncated pak footer");
			const auto Footer = ReadFileRange(Path, C.FileSize - 221, 221, C.FileSize);
			const auto Version = Get<std::uint32_t>(Footer, 21);
			if (Get<std::uint32_t>(Footer, 17) != 0x5a6f12e1 ||
				(Version != 8 && Version != 10 && Version != 11))
				throw std::runtime_error("unsupported pak footer (expected v8, v10 or v11)");
			if (Footer[16] > 1)
				throw std::runtime_error("invalid pak encryption flag");

			C.Version = Version;
			std::copy_n(Footer.begin(), 16, C.Id.begin());
			C.bEncrypted = Footer[16] != 0;
			C.IndexOffset = Get<std::uint64_t>(Footer, 25);
			C.IndexSize = Get<std::uint64_t>(Footer, 33);
			std::copy_n(Footer.begin() + 41, 20, C.IndexHash.begin());

			std::array<std::string, 5> RawMethods;
			std::size_t LastNonEmpty = 0;
			for (std::size_t i = 0; i < 5; ++i)
			{
				RawMethods[i] = ReadFixedAsciiName(Footer, 61 + i * 32, 32);
				if (!RawMethods[i].empty())
					LastNonEmpty = i + 1;
			}
			for (std::size_t i = 0; i < LastNonEmpty; ++i)
				C.CompressionMethods.push_back(std::move(RawMethods[i]));

			const auto Aligned = (C.IndexSize + 15ULL) & ~15ULL;
			if (!C.IndexSize || C.IndexSize > MaxIndex || C.IndexOffset > C.FileSize - 221 ||
				(C.bEncrypted ? Aligned : C.IndexSize) > C.FileSize - 221 - C.IndexOffset)
				throw std::runtime_error("invalid pak index range");
		}
		else
		{
			const auto Header = ReadFileRange(Path, 0, 144, C.FileSize);
			if (std::memcmp(Header.data(), "-==--==--==--==-", 16) || Header[16] < 5 || Header[16] > 8 ||
				Get<std::uint32_t>(Header, 20) != 144 || Get<std::uint32_t>(Header, 32) != 12)
				throw std::runtime_error("unsupported IoStore header (expected v5-v8)");

			C.Version = Header[16];
			C.Entries = Get<std::uint32_t>(Header, 24);
			C.BlockCount = Get<std::uint32_t>(Header, 28);
			C.MethodCount = Get<std::uint32_t>(Header, 36);
			C.MethodSize = Get<std::uint32_t>(Header, 40);
			C.CompressionBlockSize = Get<std::uint32_t>(Header, 44);
			C.IndexSize = Get<std::uint32_t>(Header, 48);
			C.PartitionCount = Get<std::uint32_t>(Header, 52);
			C.ContainerFlags = Header[80];
			const auto Seeds = Get<std::uint32_t>(Header, 84);
			C.PartitionSize = Get<std::uint64_t>(Header, 88);
			const auto Overflow = Get<std::uint32_t>(Header, 96);

			if (C.Entries > MaxEntries || C.BlockCount > MaxEntries || Seeds > MaxEntries || Overflow > MaxEntries ||
				C.MethodCount > 64 || C.MethodSize > 256 || (C.MethodCount && !C.MethodSize))
				throw std::runtime_error("invalid IoStore table dimensions");

			std::copy_n(Header.begin() + 64, 16, C.Id.begin());
			C.bEncrypted = (C.ContainerFlags & 2) != 0;

			C.ChunkIdsOffset = 144;
			C.ChunkOffsetLengthsOffset = C.ChunkIdsOffset + static_cast<std::uint64_t>(C.Entries) * 12;
			const std::uint64_t PerfectHashOffset = C.ChunkOffsetLengthsOffset + static_cast<std::uint64_t>(C.Entries) * 10;
			C.CompressionBlocksOffset = PerfectHashOffset + static_cast<std::uint64_t>(Seeds + Overflow) * 4;
			C.CompressionMethodsOffset = C.CompressionBlocksOffset + static_cast<std::uint64_t>(C.BlockCount) * 12;
			C.IndexOffset = C.CompressionMethodsOffset + static_cast<std::uint64_t>(C.MethodCount) * C.MethodSize;

			if (C.MethodCount > 0)
			{
				const auto MethodsBuf = ReadFileRange(
					Path,
					C.CompressionMethodsOffset,
					static_cast<std::uint64_t>(C.MethodCount) * C.MethodSize,
					C.FileSize);
				for (std::uint32_t i = 0; i < C.MethodCount; ++i)
					C.CompressionMethods.push_back(ReadFixedAsciiName(MethodsBuf, static_cast<std::size_t>(i) * C.MethodSize, C.MethodSize));
			}

			if (C.ContainerFlags & 4)
			{
				const auto SignatureSize = Get<std::uint32_t>(ReadFileRange(Path, C.IndexOffset, 4, C.FileSize), 0);
				if (SignatureSize > 4096)
					throw std::runtime_error("invalid IoStore signature size");
				C.IndexOffset += 4 + static_cast<std::uint64_t>(SignatureSize) * 2 + static_cast<std::uint64_t>(C.BlockCount) * 20;
			}
			if (!(C.ContainerFlags & 8))
				C.IndexSize = 0;
			if (C.IndexSize > MaxIndex || C.IndexOffset > C.FileSize || C.IndexSize > C.FileSize - C.IndexOffset ||
				(C.bEncrypted && (C.IndexSize % 16) != 0))
				throw std::runtime_error("invalid IoStore directory range");
		}

		C.Status = C.bEncrypted ? State::Missing : State::Unencrypted;
		return C;
	}

	Catalog DiscoverContainers(const std::filesystem::path& Root)
	{
		Catalog Result;
		std::error_code Ec;
		std::filesystem::recursive_directory_iterator It(Root, Ec), End;
		if (Ec)
			Result.ScanErrors.push_back(PathText(Root) + ": " + Ec.message());

		while (It != End)
		{
			const auto Path = It->path();
			const auto Attributes = GetFileAttributesW(Path.c_str());
			if (Attributes != INVALID_FILE_ATTRIBUTES && (Attributes & FILE_ATTRIBUTE_REPARSE_POINT))
			{
				It.disable_recursion_pending();
				Result.ScanErrors.push_back(PathText(Path) + ": reparse point excluded");
			}
			else
			{
				auto Ext = Path.extension().wstring();
				std::transform(Ext.begin(), Ext.end(), Ext.begin(), ::towlower);
				if (Ext == L".pak" || Ext == L".utoc")
				{
					try
					{
						Result.Containers.push_back(InspectContainer(Path));
					}
					catch (const std::exception& e)
					{
						Container C;
						C.Path = Path;
						C.bPak = (Ext == L".pak");
						C.Error = e.what();
						Result.Containers.push_back(std::move(C));
					}
				}
			}

			It.increment(Ec);
			if (Ec)
			{
				Result.ScanErrors.push_back(PathText(Path) + ": " + Ec.message());
				Ec.clear();
			}
		}

		std::sort(Result.Containers.begin(), Result.Containers.end(), [](const Container& A, const Container& B)
		{
			return A.Path < B.Path;
		});
		return Result;
	}

	bool ValidateIoDirectoryIndex(const std::span<const std::uint8_t> Data, const std::uint32_t ChunkCount)
	{
		try
		{
			std::size_t Pos = 0;
			const auto Number = [&]()
			{
				const auto N = Get<std::uint32_t>(Data, Pos);
				Pos += 4;
				return N;
			};
			const auto String = [&]()
			{
				const auto N = static_cast<std::int32_t>(Number());
				if (!N || N == (std::numeric_limits<std::int32_t>::min)())
					throw std::runtime_error("empty directory string");
				const std::uint64_t Size = N < 0 ? static_cast<std::uint64_t>(-static_cast<std::int64_t>(N)) * 2 : static_cast<std::uint64_t>(N);
				if (Size > 1024 * 1024 || Pos > Data.size() || Size > Data.size() - Pos ||
					Data[Pos + static_cast<std::size_t>(Size) - 1] ||
					(N < 0 && Data[Pos + static_cast<std::size_t>(Size) - 2]))
					throw std::runtime_error("invalid directory string");
				Pos += static_cast<std::size_t>(Size);
			};

			String();
			const auto Directories = Number();
			const auto DirectoryAt = Pos;
			if (!Directories || Directories > MaxEntries || static_cast<std::uint64_t>(Directories) * 16 > Data.size() - Pos)
				return false;
			Pos += static_cast<std::size_t>(Directories) * 16;

			const auto Files = Number();
			const auto FileAt = Pos;
			if (Files > MaxEntries || static_cast<std::uint64_t>(Files) * 12 > Data.size() - Pos)
				return false;
			Pos += static_cast<std::size_t>(Files) * 12;

			const auto Names = Number();
			if (Names > MaxEntries || static_cast<std::uint64_t>(Names) * 5 > Data.size() - Pos)
				return false;
			for (std::uint32_t i = 0; i < Names; ++i)
				String();

			const auto Valid = [](const std::uint32_t Value, const std::uint32_t Count)
			{
				return Value == kNoIndex || Value < Count;
			};
			for (std::uint32_t i = 0; i < Directories; ++i)
			{
				const auto P = DirectoryAt + static_cast<std::size_t>(i) * 16;
				if (!Valid(Get<std::uint32_t>(Data, P), Names) ||
					!Valid(Get<std::uint32_t>(Data, P + 4), Directories) ||
					!Valid(Get<std::uint32_t>(Data, P + 8), Directories) ||
					!Valid(Get<std::uint32_t>(Data, P + 12), Files))
					return false;
			}
			for (std::uint32_t i = 0; i < Files; ++i)
			{
				const auto P = FileAt + static_cast<std::size_t>(i) * 12;
				if (Get<std::uint32_t>(Data, P) >= Names ||
					!Valid(Get<std::uint32_t>(Data, P + 4), Files) ||
					Get<std::uint32_t>(Data, P + 8) >= ChunkCount)
					return false;
			}
			return Data.size() - Pos < 16;
		}
		catch (const std::runtime_error&)
		{
			return false;
		}
	}

	void VerifyContainer(Container& C, const Key& Value, CryptoContext& Crypto, Bytes* OutDecryptedIndex)
	{
		if (OutDecryptedIndex)
			OutDecryptedIndex->clear();
		if (!C.IndexSize)
		{
			C.Status = State::Available;
			return;
		}

		const auto Size = C.bPak ? ((C.IndexSize + 15ULL) & ~15ULL) : C.IndexSize;
		auto Data = ReadFileRange(C.Path, C.IndexOffset, Size, C.FileSize);
		Crypto.DecryptAesEcbInPlace(Data, Value);

		const bool bValid = C.bPak
			? Crypto.Sha1(std::span<const std::uint8_t>(Data).first(static_cast<std::size_t>(C.IndexSize))) == C.IndexHash
			: ValidateIoDirectoryIndex(Data, C.Entries);

		C.Status = bValid ? State::Verified : State::InvalidKey;
		C.Error = bValid ? "" : (C.bPak ? "pak index SHA1 mismatch" : "IoStore directory validation failed");

		if (bValid && OutDecryptedIndex)
		{
			if (C.bPak)
				Data.resize(static_cast<std::size_t>(C.IndexSize));
			*OutDecryptedIndex = std::move(Data);
		}
	}

	std::vector<IoCompressedBlock> ReadIoCompressionBlocks(const Container& C)
	{
		std::vector<IoCompressedBlock> Blocks;
		if (C.bPak || C.BlockCount == 0)
			return Blocks;

		const Bytes Raw = ReadFileRange(
			C.Path,
			C.CompressionBlocksOffset,
			static_cast<std::uint64_t>(C.BlockCount) * 12,
			C.FileSize,
			256ULL * 1024 * 1024);

		Blocks.reserve(C.BlockCount);
		for (std::uint32_t i = 0; i < C.BlockCount; ++i)
		{
			const std::size_t Off = static_cast<std::size_t>(i) * 12;
			IoCompressedBlock B;
			B.Offset = ReadU40LE(Raw, Off);
			B.CompressedSize = ReadU24LE(Raw, Off + 5);
			B.UncompressedSize = ReadU24LE(Raw, Off + 8);
			B.CompressionMethodIndex = Raw[Off + 11];
			Blocks.push_back(B);
		}
		return Blocks;
	}

	std::filesystem::path ResolveUcasPartitionPath(const std::filesystem::path& UtocPath, const std::uint32_t PartitionIndex)
	{
		std::filesystem::path Base = UtocPath;
		if (PartitionIndex == 0)
		{
			Base.replace_extension(L".ucas");
			return Base;
		}
		const std::wstring Stem = UtocPath.stem().wstring() + L"_s" + std::to_wstring(PartitionIndex) + L".ucas";
		return UtocPath.parent_path() / Stem;
	}

	ParsedListing ParseContainerListing(
		const Container& C,
		const Key* OptionalKey,
		CryptoContext& Crypto,
		const std::span<const std::uint8_t> PreloadedIndex,
		const bool bIncludePakBlocks)
	{
		ParsedListing Out;
		if (!C.IndexSize)
		{
			Out.TotalChunks = C.bPak ? 0 : C.Entries;
			return Out;
		}

		Bytes OwnedIndex;
		std::span<const std::uint8_t> IndexView = PreloadedIndex;
		if (IndexView.empty())
		{
			const auto ReadSize = (C.bPak && C.bEncrypted) ? ((C.IndexSize + 15ULL) & ~15ULL) : C.IndexSize;
			OwnedIndex = ReadFileRange(C.Path, C.IndexOffset, ReadSize, C.FileSize);
			if (C.bEncrypted)
			{
				if (!OptionalKey)
					throw std::runtime_error("missing AES key for encrypted container");
				Crypto.DecryptAesEcbInPlace(OwnedIndex, *OptionalKey);
			}
			if (C.bPak)
			{
				OwnedIndex.resize(static_cast<std::size_t>(C.IndexSize));
				if (Crypto.Sha1(OwnedIndex) != C.IndexHash)
					throw std::runtime_error("pak index SHA1 mismatch");
			}
			else if (!ValidateIoDirectoryIndex(OwnedIndex, C.Entries))
			{
				throw std::runtime_error("IoStore directory validation failed");
			}
			IndexView = OwnedIndex;
		}

		if (C.bPak)
			return ParsePakListing(C, OptionalKey, Crypto, IndexView, bIncludePakBlocks);
		return ParseIoStoreListing(C, IndexView);
	}

	bool StreamContainerListingJson(
		const std::filesystem::path& OutputPath,
		const std::filesystem::path& Root,
		const Catalog& Scan,
		const KeyMap& Keys,
		CryptoContext& Crypto,
		const bool bIncludeUnencrypted,
		const std::function<std::span<const std::uint8_t>(std::size_t)>& GetPreloadedIndex,
		ListingExportStats* OutStats)
	{
		ListingExportStats Stats{};

		std::error_code Ec;
		if (!OutputPath.parent_path().empty())
			std::filesystem::create_directories(OutputPath.parent_path(), Ec);

		std::filesystem::path Temp = OutputPath;
		Temp += L".tmp";

		{
			std::vector<char> StreamBuffer(256 * 1024);
			std::ofstream Out(Temp, std::ios::binary | std::ios::trunc);
			if (!Out)
				return false;
			Out.rdbuf()->pubsetbuf(StreamBuffer.data(), static_cast<std::streamsize>(StreamBuffer.size()));

			Out << "{\n"
			    << "\"schemaVersion\":1,"
			    << "\"capturedAtUtc\":" << QuoteJson(UtcTimestampNow()) << ','
			    << "\"root\":" << QuoteJson(PathText(Root)) << ','
			    << "\"containers\":[\n";

			bool bFirstContainer = true;
			for (std::size_t i = 0; i < Scan.Containers.size(); ++i)
			{
				const auto& C = Scan.Containers[i];
				if (C.Status == State::Unencrypted && !bIncludeUnencrypted)
					continue;

				const bool bCanParse = (C.Status == State::Verified) ||
					(C.Status == State::Unencrypted && bIncludeUnencrypted);

				ParsedListing Parsed;
				std::string ParseError = C.Error;
				if (bCanParse)
				{
					try
					{
						const Key* FoundKey = nullptr;
						if (C.bEncrypted)
						{
							const auto It = Keys.find(C.Id);
							if (It != Keys.end())
								FoundKey = &It->second;
						}
						const auto Preloaded = GetPreloadedIndex ? GetPreloadedIndex(i) : std::span<const std::uint8_t>{};
						Parsed = ParseContainerListing(C, FoundKey, Crypto, Preloaded, false);
						if (!Parsed.Error.empty() && ParseError.empty())
							ParseError = Parsed.Error;
					}
					catch (const std::exception& e)
					{
						ParseError = e.what();
						++Stats.ParseErrors;
					}
				}
				else
				{
					Parsed.TotalChunks = C.bPak ? 0 : C.Entries;
				}

				if (!bFirstContainer)
					Out << ",\n";
				bFirstContainer = false;

				const auto RelContainerPath = C.Path.lexically_relative(Root);
				const std::string DisplayContainerPath = RelContainerPath.empty() ? PathText(C.Path) : PathText(RelContainerPath);

				Out << "{\"path\":" << QuoteJson(DisplayContainerPath)
				    << ",\"type\":" << (C.bPak ? "\"pak\"" : "\"utoc\"")
				    << ",\"version\":" << C.Version
				    << ",\"status\":" << QuoteJson(StateId(C.Status))
				    << ",\"encrypted\":" << (C.bEncrypted ? "true" : "false")
				    << ",\"guid\":" << QuoteJson(C.bEncrypted ? GuidText(C.Id) : "")
				    << ",\"mountPoint\":" << QuoteJson(Parsed.MountPoint)
				    << ",\"compressionBlockSize\":" << C.CompressionBlockSize
				    << ",\"partitionCount\":" << C.PartitionCount
				    << ",\"partitionSize\":" << C.PartitionSize
				    << ",\"compressionMethods\":[";
				for (std::size_t m = 0; m < C.CompressionMethods.size(); ++m)
				{
					if (m > 0)
						Out << ',';
					Out << QuoteJson(C.CompressionMethods[m]);
				}
				Out << "],\"totalChunks\":" << Parsed.TotalChunks
				    << ",\"indexedFiles\":" << Parsed.Entries.size()
				    << ",\"error\":" << QuoteJson(ParseError)
				    << ",\"entries\":[";

				for (std::size_t e = 0; e < Parsed.Entries.size(); ++e)
				{
					const auto& E = Parsed.Entries[e];
					if (e > 0)
						Out << ',';
					Out << "\n  {\"path\":" << QuoteJson(E.Path)
					    << ",\"offset\":" << E.Offset
					    << ",\"size\":" << E.Size
					    << ",\"uncompressedSize\":" << E.UncompressedSize
					    << ",\"codec\":" << E.Codec
					    << ",\"blockCount\":" << E.BlockCount
					    << ",\"encrypted\":" << (E.bEncrypted ? "true" : "false");
					if (!C.bPak)
					{
						Out << ",\"tocIndex\":" << E.TocIndex
						    << ",\"chunkId\":" << QuoteJson(HexBytes(E.ChunkId))
						    << ",\"virtualOffset\":" << E.VirtualOffset
						    << ",\"firstBlock\":" << E.FirstBlock
						    << ",\"partition\":" << E.Partition;
					}
					else if (E.bDeleted)
					{
						Out << ",\"deleted\":true";
					}
					Out << '}';
				}

				if (!Parsed.Entries.empty())
					Out << '\n';
				Out << "]}";

				++Stats.ContainersWritten;
				Stats.TotalEntries += Parsed.Entries.size();

				if (!Out)
					return false;
			}

			Out << "\n]}\n";
			Out.flush();
			if (!Out)
				return false;
		}

		if (!MoveFileExW(Temp.c_str(), OutputPath.c_str(), MOVEFILE_REPLACE_EXISTING))
		{
			DeleteFileW(Temp.c_str());
			return false;
		}

		if (OutStats)
			*OutStats = Stats;
		return true;
	}
}
