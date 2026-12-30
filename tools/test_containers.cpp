#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "AesKeys/ContainerFormat.h"
#include "Compression/zstd.h"
#include "Json/json.hpp"

using namespace ContainerFormat;

namespace
{
	void Require(const bool Cond, const std::string_view Msg)
	{
		if (!Cond)
			throw std::runtime_error("TEST FAILED: " + std::string(Msg));
	}

	void AppendU8(Bytes& B, const std::uint8_t V) { B.push_back(V); }
	void AppendU16LE(Bytes& B, const std::uint16_t V)
	{
		B.push_back(static_cast<std::uint8_t>(V & 0xFF));
		B.push_back(static_cast<std::uint8_t>((V >> 8) & 0xFF));
	}
	void AppendU24LE(Bytes& B, const std::uint32_t V)
	{
		B.push_back(static_cast<std::uint8_t>(V & 0xFF));
		B.push_back(static_cast<std::uint8_t>((V >> 8) & 0xFF));
		B.push_back(static_cast<std::uint8_t>((V >> 16) & 0xFF));
	}
	void AppendU32LE(Bytes& B, const std::uint32_t V)
	{
		for (int i = 0; i < 4; ++i)
			B.push_back(static_cast<std::uint8_t>((V >> (i * 8)) & 0xFF));
	}
	void AppendI32LE(Bytes& B, const std::int32_t V) { AppendU32LE(B, static_cast<std::uint32_t>(V)); }
	void AppendU40LE(Bytes& B, const std::uint64_t V)
	{
		for (int i = 0; i < 5; ++i)
			B.push_back(static_cast<std::uint8_t>((V >> (i * 8)) & 0xFF));
	}
	void AppendU40BE(Bytes& B, const std::uint64_t V)
	{
		for (int i = 4; i >= 0; --i)
			B.push_back(static_cast<std::uint8_t>((V >> (i * 8)) & 0xFF));
	}
	void AppendU64LE(Bytes& B, const std::uint64_t V)
	{
		for (int i = 0; i < 8; ++i)
			B.push_back(static_cast<std::uint8_t>((V >> (i * 8)) & 0xFF));
	}
	void AppendI64LE(Bytes& B, const std::int64_t V) { AppendU64LE(B, static_cast<std::uint64_t>(V)); }
	void AppendBytes(Bytes& B, const std::span<const std::uint8_t> Data)
	{
		B.insert(B.end(), Data.begin(), Data.end());
	}

	void AppendFStringAscii(Bytes& B, const std::string_view S)
	{
		AppendI32LE(B, static_cast<std::int32_t>(S.size() + 1));
		B.insert(B.end(), S.begin(), S.end());
		B.push_back(0);
	}

	void AppendFStringUtf16(Bytes& B, const std::u16string_view S)
	{
		AppendI32LE(B, -static_cast<std::int32_t>(S.size() + 1));
		for (const char16_t Ch : S)
			AppendU16LE(B, static_cast<std::uint16_t>(Ch));
		AppendU16LE(B, 0);
	}

	Bytes PadAndEncrypt(Bytes Plain, const Key& K, CryptoContext& Crypto)
	{
		const std::size_t Aligned = (Plain.size() + 15) & ~std::size_t(15);
		Plain.resize(Aligned, 0);
		if (!Plain.empty())
			Crypto.EncryptAesEcbInPlace(Plain, K);
		return Plain;
	}

	Bytes CompressZstd(const std::span<const std::uint8_t> Src)
	{
		const std::size_t Bound = ZSTD_compressBound(Src.size());
		Bytes Out(Bound);
		const std::size_t Written = ZSTD_compress(Out.data(), Out.size(), Src.data(), Src.size(), 3);
		Require(!ZSTD_isError(Written), "ZSTD_compress failed");
		Out.resize(Written);
		return Out;
	}

	/* Minimal valid RFC 1950 zlib stream using stored deflate blocks + Adler-32 */
	Bytes CompressZlibStored(const std::span<const std::uint8_t> Src)
	{
		Bytes Out;
		Out.push_back(0x78);
		Out.push_back(0x01);

		std::size_t Pos = 0;
		while (Pos < Src.size() || Pos == 0)
		{
			const std::size_t Chunk = (std::min<std::size_t>)(Src.size() - Pos, 65535);
			const bool bFinal = (Pos + Chunk >= Src.size());
			Out.push_back(bFinal ? 0x01 : 0x00);
			const std::uint16_t Len = static_cast<std::uint16_t>(Chunk);
			const std::uint16_t NLen = static_cast<std::uint16_t>(~Len);
			AppendU16LE(Out, Len);
			AppendU16LE(Out, NLen);
			if (Chunk > 0)
				AppendBytes(Out, Src.subspan(Pos, Chunk));
			Pos += Chunk;
			if (bFinal)
				break;
		}

		std::uint32_t S1 = 1, S2 = 0;
		for (const auto Byte : Src)
		{
			S1 = (S1 + Byte) % 65521u;
			S2 = (S2 + S1) % 65521u;
		}
		const std::uint32_t Adler = (S2 << 16) | S1;
		Out.push_back(static_cast<std::uint8_t>((Adler >> 24) & 0xFF));
		Out.push_back(static_cast<std::uint8_t>((Adler >> 16) & 0xFF));
		Out.push_back(static_cast<std::uint8_t>((Adler >> 8) & 0xFF));
		Out.push_back(static_cast<std::uint8_t>(Adler & 0xFF));
		return Out;
	}

	/* Minimal valid LZ4 block compressor emitting literals + a match for repeated pattern */
	Bytes CompressLz4Simple(const std::span<const std::uint8_t> Src)
	{
		Bytes Out;
		/* If data starts with 16 bytes repeated across the rest, emit 16 literals + match! */
		if (Src.size() > 32)
		{
			bool bRepeats16 = true;
			for (std::size_t i = 16; i < Src.size(); ++i)
			{
				if (Src[i] != Src[i - 16])
				{
					bRepeats16 = false;
					break;
				}
			}
			if (bRepeats16)
			{
				const std::size_t LitLen = 16;
				const std::size_t MatchLen = Src.size() - 16;
				const std::size_t MatchCode = MatchLen - 4;
				const std::uint8_t Token = static_cast<std::uint8_t>(
					(15u << 4) | static_cast<std::uint8_t>((std::min<std::size_t>)(MatchCode, 15)));
				Out.push_back(Token);
				Out.push_back(static_cast<std::uint8_t>(LitLen - 15));
				AppendBytes(Out, Src.first(16));
				AppendU16LE(Out, 16); /* offset = 16 */
				if (MatchCode >= 15)
				{
					std::size_t Rem = MatchCode - 15;
					while (Rem >= 255)
					{
						Out.push_back(255);
						Rem -= 255;
					}
					Out.push_back(static_cast<std::uint8_t>(Rem));
				}
				return Out;
			}
		}
		/* Pure literals fallback */
		std::size_t LitLen = Src.size();
		const std::uint8_t Token = static_cast<std::uint8_t>((std::min<std::size_t>)(LitLen, 15) << 4);
		Out.push_back(Token);
		if (LitLen >= 15)
		{
			std::size_t Rem = LitLen - 15;
			while (Rem >= 255)
			{
				Out.push_back(255);
				Rem -= 255;
			}
			Out.push_back(static_cast<std::uint8_t>(Rem));
		}
		AppendBytes(Out, Src);
		return Out;
	}

	Bytes MakePatternBytes(const std::size_t Size, const std::uint8_t Seed)
	{
		Bytes Out(Size);
		for (std::size_t i = 0; i < Size; ++i)
			Out[i] = static_cast<std::uint8_t>((Seed + (i * 131) + (i >> 3)) & 0xFF);
		return Out;
	}

	Bytes MakeRepeating16Bytes(const std::size_t Size, const std::uint8_t Seed)
	{
		Bytes Out(Size);
		for (std::size_t i = 0; i < Size; ++i)
			Out[i] = static_cast<std::uint8_t>((Seed + (i % 16) * 7) & 0xFF);
		return Out;
	}

	void WriteBinaryFile(const std::filesystem::path& Path, const Bytes& Data)
	{
		std::filesystem::create_directories(Path.parent_path());
		std::ofstream Stream(Path, std::ios::binary | std::ios::trunc);
		Require(static_cast<bool>(Stream), "cannot create file " + PathText(Path));
		if (!Data.empty())
			Stream.write(reinterpret_cast<const char*>(Data.data()), static_cast<std::streamsize>(Data.size()));
		Require(static_cast<bool>(Stream), "failed writing file " + PathText(Path));
	}

	Bytes ReadBinaryFile(const std::filesystem::path& Path)
	{
		std::ifstream Stream(Path, std::ios::binary);
		Require(static_cast<bool>(Stream), "cannot open file " + PathText(Path));
		Stream.seekg(0, std::ios::end);
		const auto Size = static_cast<std::size_t>(Stream.tellg());
		Stream.seekg(0, std::ios::beg);
		Bytes Out(Size);
		if (Size > 0)
			Stream.read(reinterpret_cast<char*>(Out.data()), static_cast<std::streamsize>(Size));
		return Out;
	}

	void AppendUnencodedPakEntry(
		Bytes& Buf,
		const std::int64_t Offset,
		const std::int64_t Size,
		const std::int64_t UncompressedSize,
		const std::uint32_t CodecIdx,
		const std::array<std::uint8_t, 20>& Hash,
		const std::vector<PakCompressionBlock>& Blocks,
		const bool bEncrypted,
		const std::uint32_t BlockSize)
	{
		AppendI64LE(Buf, Offset);
		AppendI64LE(Buf, Size);
		AppendI64LE(Buf, UncompressedSize);
		AppendU32LE(Buf, CodecIdx);
		AppendBytes(Buf, Hash);
		if (CodecIdx != 0)
		{
			AppendI32LE(Buf, static_cast<std::int32_t>(Blocks.size()));
			for (const auto& B : Blocks)
			{
				AppendI64LE(Buf, static_cast<std::int64_t>(B.CompressedStart));
				AppendI64LE(Buf, static_cast<std::int64_t>(B.CompressedEnd));
			}
		}
		AppendU8(Buf, bEncrypted ? 1 : 0);
		AppendU32LE(Buf, BlockSize);
	}

	void AppendPakFooter(
		Bytes& Pak,
		const Guid& Id,
		const bool bEncrypted,
		const std::uint32_t Version,
		const std::uint64_t IndexOffset,
		const std::uint64_t IndexSize,
		const std::array<std::uint8_t, 20>& IndexHash,
		const std::vector<std::string>& Methods)
	{
		AppendBytes(Pak, Id);
		AppendU8(Pak, bEncrypted ? 1 : 0);
		AppendU32LE(Pak, 0x5A6F12E1u);
		AppendU32LE(Pak, Version);
		AppendU64LE(Pak, IndexOffset);
		AppendU64LE(Pak, IndexSize);
		AppendBytes(Pak, IndexHash);
		for (std::size_t i = 0; i < 5; ++i)
		{
			std::array<std::uint8_t, 32> Name{};
			if (i < Methods.size())
			{
				const std::size_t N = (std::min<std::size_t>)(Methods[i].size(), 31);
				std::memcpy(Name.data(), Methods[i].data(), N);
			}
			AppendBytes(Pak, Name);
		}
	}

	struct PakEntrySpec
	{
		std::string Path;
		Bytes PlainPayload;
		std::uint32_t CodecIdx = 0; /* 0=None, 1=Zstd, 2=Zlib, 3=LZ4 */
		std::uint32_t BlockSize = 4096;
		bool bEncrypted = false;
	};

	struct BuiltPakEntry
	{
		std::string Path;
		std::uint64_t Offset = 0;
		std::uint64_t Size = 0;
		std::uint64_t UncompressedSize = 0;
		std::uint32_t CodecIdx = 0;
		std::uint32_t BlockSize = 0;
		bool bEncrypted = false;
		std::array<std::uint8_t, 20> Hash{};
		std::vector<PakCompressionBlock> Blocks;
	};

	BuiltPakEntry WritePakEntryData(Bytes& Pak, const PakEntrySpec& Spec, const Key& K, CryptoContext& Crypto)
	{
		BuiltPakEntry Built;
		Built.Path = Spec.Path;
		Built.Offset = Pak.size();
		Built.UncompressedSize = Spec.PlainPayload.size();
		Built.CodecIdx = Spec.CodecIdx;
		Built.BlockSize = Spec.CodecIdx == 0 ? 0 : Spec.BlockSize;
		Built.bEncrypted = Spec.bEncrypted;
		Built.Hash = Crypto.Sha1(Spec.PlainPayload);

		if (Spec.CodecIdx == 0)
		{
			Built.Size = Spec.PlainPayload.size();
			AppendUnencodedPakEntry(Pak, 0, Built.Size, Built.UncompressedSize, 0, Built.Hash, {}, Spec.bEncrypted, 0);
			Bytes Payload = Spec.bEncrypted ? PadAndEncrypt(Spec.PlainPayload, K, Crypto) : Spec.PlainPayload;
			AppendBytes(Pak, Payload);
			return Built;
		}

		std::vector<Bytes> CompBlocks;
		for (std::size_t Pos = 0; Pos < Spec.PlainPayload.size(); Pos += Spec.BlockSize)
		{
			const std::size_t Len = (std::min<std::size_t>)(Spec.BlockSize, Spec.PlainPayload.size() - Pos);
			const auto Slice = std::span<const std::uint8_t>(Spec.PlainPayload).subspan(Pos, Len);
			if (Spec.CodecIdx == 1) CompBlocks.push_back(CompressZstd(Slice));
			else if (Spec.CodecIdx == 2) CompBlocks.push_back(CompressZlibStored(Slice));
			else if (Spec.CodecIdx == 3) CompBlocks.push_back(CompressLz4Simple(Slice));
			else throw std::runtime_error("unexpected codec");
		}

		const std::uint64_t HeaderSize = 53 + 4 + static_cast<std::uint64_t>(CompBlocks.size()) * 16;
		std::uint64_t Cur = HeaderSize;
		std::uint64_t TotalComp = 0;
		for (const auto& Cb : CompBlocks)
		{
			Built.Blocks.push_back({ Cur, Cur + Cb.size() });
			TotalComp += Cb.size();
			Cur += Spec.bEncrypted ? ((Cb.size() + 15ULL) & ~15ULL) : Cb.size();
		}
		Built.Size = TotalComp;

		AppendUnencodedPakEntry(Pak, 0, Built.Size, Built.UncompressedSize, Spec.CodecIdx, Built.Hash, Built.Blocks, Spec.bEncrypted, Spec.BlockSize);
		for (const auto& Cb : CompBlocks)
		{
			Bytes Stored = Spec.bEncrypted ? PadAndEncrypt(Cb, K, Crypto) : Cb;
			AppendBytes(Pak, Stored);
		}
		return Built;
	}

	void BuildPakV8Fixture(
		const std::filesystem::path& Path,
		const Guid& Id,
		const Key& K,
		const bool bEncryptIndex,
		const std::vector<PakEntrySpec>& Specs,
		CryptoContext& Crypto)
	{
		Bytes Pak;
		std::vector<BuiltPakEntry> Built;
		for (const auto& S : Specs)
			Built.push_back(WritePakEntryData(Pak, S, K, Crypto));

		Bytes Index;
		AppendFStringAscii(Index, "../../../");
		AppendI32LE(Index, static_cast<std::int32_t>(Built.size()));
		for (const auto& E : Built)
		{
			AppendFStringAscii(Index, E.Path);
			AppendUnencodedPakEntry(
				Index,
				static_cast<std::int64_t>(E.Offset),
				static_cast<std::int64_t>(E.Size),
				static_cast<std::int64_t>(E.UncompressedSize),
				E.CodecIdx,
				E.Hash,
				E.Blocks,
				E.bEncrypted,
				E.BlockSize);
		}

		const std::uint64_t IndexOffset = Pak.size();
		const std::uint64_t IndexSize = Index.size();
		const auto IndexHash = Crypto.Sha1(Index);
		Bytes StoredIndex = bEncryptIndex ? PadAndEncrypt(Index, K, Crypto) : Index;
		AppendBytes(Pak, StoredIndex);
		AppendPakFooter(Pak, Id, bEncryptIndex, 8, IndexOffset, IndexSize, IndexHash, { "Zstd", "Zlib", "LZ4" });
		WriteBinaryFile(Path, Pak);
	}

	std::int32_t AppendEncodedPakEntry(Bytes& Encoded, const BuiltPakEntry& E)
	{
		const std::int32_t StartOffset = static_cast<std::int32_t>(Encoded.size());
		const bool bBlockSizeCustom = (E.BlockSize != 0) && (((E.BlockSize & 0x7FFu) != 0) || ((E.BlockSize >> 11) >= 0x3Fu));
		std::uint32_t Flags = 0;
		Flags |= (1u << 31); /* 32-bit offset */
		Flags |= (1u << 30); /* 32-bit uncompressed size */
		Flags |= (1u << 29); /* 32-bit size */
		Flags |= ((E.CodecIdx & 0x3Fu) << 23);
		if (E.bEncrypted)
			Flags |= (1u << 22);
		Flags |= ((static_cast<std::uint32_t>(E.Blocks.size()) & 0xFFFFu) << 6);
		if (bBlockSizeCustom)
			Flags |= 0x3Fu;
		else
			Flags |= ((E.BlockSize >> 11) & 0x3Fu);

		AppendU32LE(Encoded, Flags);
		if (bBlockSizeCustom)
			AppendU32LE(Encoded, E.BlockSize);
		AppendU32LE(Encoded, static_cast<std::uint32_t>(E.Offset));
		AppendU32LE(Encoded, static_cast<std::uint32_t>(E.UncompressedSize));
		if (E.CodecIdx != 0)
			AppendU32LE(Encoded, static_cast<std::uint32_t>(E.Size));

		if (!E.Blocks.empty() && !(E.Blocks.size() == 1 && !E.bEncrypted))
		{
			for (const auto& B : E.Blocks)
				AppendU32LE(Encoded, static_cast<std::uint32_t>(B.CompressedEnd - B.CompressedStart));
		}
		return StartOffset;
	}

	void BuildPakV11Fixture(
		const std::filesystem::path& Path,
		const Guid& Id,
		const Key& K,
		const std::vector<PakEntrySpec>& EncodedSpecs,
		const PakEntrySpec& FallbackSpec,
		CryptoContext& Crypto)
	{
		Bytes Pak;
		std::vector<BuiltPakEntry> EncBuilt;
		for (const auto& S : EncodedSpecs)
			EncBuilt.push_back(WritePakEntryData(Pak, S, K, Crypto));
		const BuiltPakEntry FallbackBuilt = WritePakEntryData(Pak, FallbackSpec, K, Crypto);

		Bytes EncodedBuf;
		/* Build FullDirectoryIndex: Dir -> (File -> Location) */
		std::map<std::string, std::vector<std::pair<std::string, std::int32_t>>> Dirs;
		for (const auto& E : EncBuilt)
		{
			const std::int32_t Loc = AppendEncodedPakEntry(EncodedBuf, E);
			const auto Slash = E.Path.rfind('/');
			const std::string Dir = (Slash == std::string::npos) ? "/" : E.Path.substr(0, Slash + 1);
			const std::string File = (Slash == std::string::npos) ? E.Path : E.Path.substr(Slash + 1);
			Dirs[Dir].push_back({ File, Loc });
		}
		{
			const auto Slash = FallbackBuilt.Path.rfind('/');
			const std::string Dir = (Slash == std::string::npos) ? "/" : FallbackBuilt.Path.substr(0, Slash + 1);
			const std::string File = (Slash == std::string::npos) ? FallbackBuilt.Path : FallbackBuilt.Path.substr(Slash + 1);
			Dirs[Dir].push_back({ File, -1 }); /* index 0 in fallback Files[] */
		}

		Bytes FullDirIndex;
		AppendI32LE(FullDirIndex, static_cast<std::int32_t>(Dirs.size()));
		for (const auto& [DirName, Files] : Dirs)
		{
			AppendFStringAscii(FullDirIndex, DirName);
			AppendI32LE(FullDirIndex, static_cast<std::int32_t>(Files.size()));
			for (const auto& [FileName, Loc] : Files)
			{
				AppendFStringAscii(FullDirIndex, FileName);
				AppendI32LE(FullDirIndex, Loc);
			}
		}

		const std::uint64_t FullDirOffset = Pak.size();
		const std::uint64_t FullDirSize = FullDirIndex.size();
		const auto FullDirHash = Crypto.Sha1(FullDirIndex);
		AppendBytes(Pak, PadAndEncrypt(FullDirIndex, K, Crypto));

		/* Primary index */
		Bytes Primary;
		AppendFStringAscii(Primary, "../../../SilverPalace/Content/");
		AppendI32LE(Primary, static_cast<std::int32_t>(EncBuilt.size() + 1));
		AppendU64LE(Primary, 0x1122334455667788ULL); /* PathHashSeed */
		AppendI32LE(Primary, 0); /* bHasPathHashIndex */
		AppendI32LE(Primary, 1); /* bHasFullDirectoryIndex */
		AppendI64LE(Primary, static_cast<std::int64_t>(FullDirOffset));
		AppendI64LE(Primary, static_cast<std::int64_t>(FullDirSize));
		AppendBytes(Primary, FullDirHash);
		AppendI32LE(Primary, static_cast<std::int32_t>(EncodedBuf.size()));
		AppendBytes(Primary, EncodedBuf);
		AppendI32LE(Primary, 1); /* 1 fallback file */
		AppendUnencodedPakEntry(
			Primary,
			static_cast<std::int64_t>(FallbackBuilt.Offset),
			static_cast<std::int64_t>(FallbackBuilt.Size),
			static_cast<std::int64_t>(FallbackBuilt.UncompressedSize),
			FallbackBuilt.CodecIdx,
			FallbackBuilt.Hash,
			FallbackBuilt.Blocks,
			FallbackBuilt.bEncrypted,
			FallbackBuilt.BlockSize);

		const std::uint64_t PrimaryOffset = Pak.size();
		const std::uint64_t PrimarySize = Primary.size();
		const auto PrimaryHash = Crypto.Sha1(Primary);
		AppendBytes(Pak, PadAndEncrypt(Primary, K, Crypto));
		AppendPakFooter(Pak, Id, true, 11, PrimaryOffset, PrimarySize, PrimaryHash, { "Zstd", "Zlib", "LZ4" });
		WriteBinaryFile(Path, Pak);
	}

	struct IoFixtureResult
	{
		Bytes Chunk0;
		Bytes Chunk1;
		Bytes Chunk2;
		std::array<std::uint8_t, 12> Chunk2Id{};
	};

	IoFixtureResult BuildIoStoreFixture(
		const std::filesystem::path& UtocPath,
		const Guid& Id,
		const Key& K,
		CryptoContext& Crypto)
	{
		constexpr std::uint32_t BlockSize = 4096;
		constexpr std::uint64_t PartitionSize = 2048;

		IoFixtureResult Res;
		/* Chunk 0: 4500 bytes (Block 0 = 4096B Zstd, Block 1 first 404B)
		 * Chunk 1: starts at VirtualOffset = 4096 + 500 (offsetInFirstBlock = 500!), length = 4200 bytes
		 *          (spans Block 1 remainder 3596B + Block 2 first 604B)
		 * Chunk 2: unindexed chunk, starts at VirtualOffset = 8192 + 1000, length = 300 bytes (in Block 2)
		 */
		Bytes Block0Plain = MakePatternBytes(BlockSize, 0x11);
		Bytes Block1Plain = MakeRepeating16Bytes(BlockSize, 0x22);
		Bytes Block2Plain = MakePatternBytes(2000, 0x33);

		Res.Chunk0.insert(Res.Chunk0.end(), Block0Plain.begin(), Block0Plain.end());
		Res.Chunk0.insert(Res.Chunk0.end(), Block1Plain.begin(), Block1Plain.begin() + 404);

		Res.Chunk1.insert(Res.Chunk1.end(), Block1Plain.begin() + 500, Block1Plain.end());
		Res.Chunk1.insert(Res.Chunk1.end(), Block2Plain.begin(), Block2Plain.begin() + 604);

		Res.Chunk2.insert(Res.Chunk2.end(), Block2Plain.begin() + 1000, Block2Plain.begin() + 1300);

		/* Compress each block with a different method! */
		Bytes Comp0 = CompressZstd(Block0Plain);        /* codec 1 = Zstd */
		Bytes Comp1 = CompressLz4Simple(Block1Plain);   /* codec 3 = LZ4  */
		Bytes Comp2 = CompressZlibStored(Block2Plain);  /* codec 2 = Zlib */

		/* Encrypt each block with 16-byte AES alignment */
		Bytes Enc0 = PadAndEncrypt(Comp0, K, Crypto);
		Bytes Enc1 = PadAndEncrypt(Comp1, K, Crypto);
		Bytes Enc2 = PadAndEncrypt(Comp2, K, Crypto);

		/* Place Block 0 in Partition 0 (.ucas), Block 1 & Block 2 in Partition 1 (_s1.ucas) */
		Require(Enc0.size() <= PartitionSize, "Enc0 fits in partition 0");
		Bytes Part0 = Enc0;
		Part0.resize(static_cast<std::size_t>(PartitionSize), 0);

		Bytes Part1;
		const std::uint64_t Off0 = 0;
		const std::uint64_t Off1 = PartitionSize + Part1.size();
		AppendBytes(Part1, Enc1);
		const std::uint64_t Off2 = PartitionSize + Part1.size();
		AppendBytes(Part1, Enc2);

		WriteBinaryFile(ResolveUcasPartitionPath(UtocPath, 0), Part0);
		WriteBinaryFile(ResolveUcasPartitionPath(UtocPath, 1), Part1);

		/* Build FIoDirectoryIndexResource:
		 * MountPoint = "../../../"
		 * Dirs:
		 *   0: root (Name=kNoIndex, FirstChild=1, NextSibling=kNoIndex, FirstFile=kNoIndex)
		 *   1: "SilverPalace" (Name=0, FirstChild=2, NextSibling=3, FirstFile=kNoIndex)
		 *   2: "Content" (Name=1, FirstChild=kNoIndex, NextSibling=kNoIndex, FirstFile=0)
		 *   3: UTF-16 u"角色" (Name=3, FirstChild=kNoIndex, NextSibling=kNoIndex, FirstFile=1)
		 * Files:
		 *   0: "Mesh.uasset" (Name=2, NextFile=kNoIndex, UserData=0)
		 *   1: UTF-16 u"白银之城.uasset" (Name=4, NextFile=kNoIndex, UserData=1)
		 */
		Bytes DirIdx;
		AppendFStringAscii(DirIdx, "../../../");
		AppendU32LE(DirIdx, 4); /* 4 dirs */
		/* dir 0 */ AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, 1);        AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, kNoIndex);
		/* dir 1 */ AppendU32LE(DirIdx, 0);        AppendU32LE(DirIdx, 2);        AppendU32LE(DirIdx, 3);        AppendU32LE(DirIdx, kNoIndex);
		/* dir 2 */ AppendU32LE(DirIdx, 1);        AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, 0);
		/* dir 3 */ AppendU32LE(DirIdx, 3);        AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, 1);

		AppendU32LE(DirIdx, 2); /* 2 files */
		/* file 0 */ AppendU32LE(DirIdx, 2); AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, 0);
		/* file 1 */ AppendU32LE(DirIdx, 4); AppendU32LE(DirIdx, kNoIndex); AppendU32LE(DirIdx, 1);

		AppendU32LE(DirIdx, 5); /* 5 names */
		AppendFStringAscii(DirIdx, "SilverPalace");
		AppendFStringAscii(DirIdx, "Content");
		AppendFStringAscii(DirIdx, "Mesh.uasset");
		AppendFStringUtf16(DirIdx, u"\u89D2\u8272"); /* 角色 */
		AppendFStringUtf16(DirIdx, u"\u767D\u94F6\u4E4B\u57CE.uasset"); /* 白银之城.uasset */

		Bytes EncDirIdx = PadAndEncrypt(DirIdx, K, Crypto);

		/* Build 144-byte FIoStoreTocHeader (v8) */
		Bytes Utoc(144, 0);
		std::memcpy(Utoc.data(), "-==--==--==--==-", 16);
		Utoc[16] = 8; /* Version 8 */
		auto SetU32 = [&](const std::size_t Off, const std::uint32_t V) { std::memcpy(Utoc.data() + Off, &V, 4); };
		auto SetU64 = [&](const std::size_t Off, const std::uint64_t V) { std::memcpy(Utoc.data() + Off, &V, 8); };
		SetU32(20, 144); /* TocHeaderSize */
		SetU32(24, 3);   /* TocEntryCount */
		SetU32(28, 3);   /* TocCompressedBlockEntryCount */
		SetU32(32, 12);  /* TocCompressedBlockEntrySize */
		SetU32(36, 3);   /* CompressionMethodNameCount */
		SetU32(40, 32);  /* CompressionMethodNameLength */
		SetU32(44, BlockSize);
		SetU32(48, static_cast<std::uint32_t>(EncDirIdx.size()));
		SetU32(52, 2);   /* PartitionCount */
		SetU64(56, 0xCAFEBABE12345678ULL); /* ContainerId */
		std::memcpy(Utoc.data() + 64, Id.data(), 16);
		Utoc[80] = 1 | 2 | 8; /* Compressed | Encrypted | Indexed */
		SetU32(84, 0);   /* Seeds */
		SetU64(88, PartitionSize);
		SetU32(96, 0);   /* Overflow */

		/* ChunkIds (3 * 12B) */
		std::array<std::uint8_t, 12> Id0{ 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x00,0x00,0x00,0x01 };
		std::array<std::uint8_t, 12> Id1{ 0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x00,0x00,0x00,0x01 };
		Res.Chunk2Id = { 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,0x02,0x00,0x00,0x00,0x04 };
		AppendBytes(Utoc, Id0);
		AppendBytes(Utoc, Id1);
		AppendBytes(Utoc, Res.Chunk2Id);

		/* ChunkOffsetLengths (3 * 10B, big-endian 40-bit offset + 40-bit length) */
		AppendU40BE(Utoc, 0);              AppendU40BE(Utoc, Res.Chunk0.size());
		AppendU40BE(Utoc, 4096 + 500);     AppendU40BE(Utoc, Res.Chunk1.size());
		AppendU40BE(Utoc, 8192 + 1000);    AppendU40BE(Utoc, Res.Chunk2.size());

		/* CompressionBlocks (3 * 12B) */
		AppendU40LE(Utoc, Off0); AppendU24LE(Utoc, static_cast<std::uint32_t>(Comp0.size())); AppendU24LE(Utoc, BlockSize); AppendU8(Utoc, 1); /* Zstd */
		AppendU40LE(Utoc, Off1); AppendU24LE(Utoc, static_cast<std::uint32_t>(Comp1.size())); AppendU24LE(Utoc, BlockSize); AppendU8(Utoc, 3); /* LZ4  */
		AppendU40LE(Utoc, Off2); AppendU24LE(Utoc, static_cast<std::uint32_t>(Comp2.size())); AppendU24LE(Utoc, static_cast<std::uint32_t>(Block2Plain.size())); AppendU8(Utoc, 2); /* Zlib */

		/* CompressionMethods (3 * 32B) */
		for (const char* Name : { "Zstd", "Zlib", "LZ4" })
		{
			std::array<std::uint8_t, 32> Slot{};
			std::memcpy(Slot.data(), Name, std::strlen(Name));
			AppendBytes(Utoc, Slot);
		}

		/* DirectoryIndex */
		AppendBytes(Utoc, EncDirIdx);
		WriteBinaryFile(UtocPath, Utoc);
		return Res;
	}

	int RunProcess(const std::wstring& CommandLine)
	{
		std::wstring Mutable = CommandLine;
		STARTUPINFOW Si{};
		Si.cb = sizeof(Si);
		PROCESS_INFORMATION Pi{};
		Require(CreateProcessW(nullptr, Mutable.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &Si, &Pi) != 0,
			"CreateProcessW failed");
		WaitForSingleObject(Pi.hProcess, INFINITE);
		DWORD Code = 1;
		GetExitCodeProcess(Pi.hProcess, &Code);
		CloseHandle(Pi.hThread);
		CloseHandle(Pi.hProcess);
		return static_cast<int>(Code);
	}
}

int main(int Argc, char** Argv)
{
	try
	{
		Require(Argc >= 2, "pass path to container_extract.exe as argv[1]");
		const std::filesystem::path CliExe = Argv[1];

		const auto WorkDir = std::filesystem::temp_directory_path() / "dumper7_container_test";
		std::error_code Ec;
		std::filesystem::remove_all(WorkDir, Ec);
		const auto GameRoot = WorkDir / "Game";
		const auto PaksDir = GameRoot / "Content" / "Paks";
		const auto OutDir = WorkDir / "Extracted";
		const auto KeysFile = WorkDir / "aes-keys.json";
		const auto ListingFile = WorkDir / "container-listing.json";
		const auto ListingEncOnlyFile = WorkDir / "container-listing-enc-only.json";

		CryptoContext Crypto;
		const Guid GuidA{ 0x10,0x20,0x30,0x40, 0x50,0x60,0x70,0x80, 0x90,0xA0,0xB0,0xC0, 0xD0,0xE0,0xF0,0x01 };
		const Key KeyA = {
			0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0x10,0x32,0x54,0x76,0x98,0xBA,0xDC,0xFE,
			0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99
		};
		KeyMap Keys;
		Keys[GuidA] = KeyA;
		Require(WriteTextFileAtomic(KeysFile, FormatKeysJson(Keys)), "write aes-keys.json");

		/* 1. Encrypted PAK v8 (raw + Zstd multi-block + Zlib + LZ4) */
		const Bytes V8Plain = MakePatternBytes(57, 0x41);
		const Bytes V8Zstd = MakePatternBytes(6000, 0x42);
		const Bytes V8Zlib = MakePatternBytes(5000, 0x43);
		const Bytes V8Lz4 = MakeRepeating16Bytes(4096, 0x44);
		BuildPakV8Fixture(
			PaksDir / "pak_v8_enc.pak",
			GuidA,
			KeyA,
			true,
			{
				{ "Game/Config/Plain.ini", V8Plain, 0, 0, true },
				{ "Game/Data/ZstdMulti.bin", V8Zstd, 1, 4096, true },
				{ "Game/Data/ZlibData.bin", V8Zlib, 2, 4096, true },
				{ "Game/Data/Lz4Data.bin", V8Lz4, 3, 4096, true }
			},
			Crypto);

		/* 2. Unencrypted PAK v8 */
		const Bytes PlainPakData = MakePatternBytes(123, 0x55);
		BuildPakV8Fixture(
			PaksDir / "pak_v8_plain.pak",
			Guid{},
			Key{},
			false,
			{ { "Game/Unencrypted/Hello.txt", PlainPakData, 0, 0, false } },
			Crypto);

		/* 3. Encrypted PAK v11 (FullDirectoryIndex + EncodedPakEntries + single-block plain + fallback + traversal) */
		const Bytes V11Logo = MakePatternBytes(99, 0x61);
		const Bytes V11Audio = MakePatternBytes(7000, 0x62);
		const Bytes V11SingleUnenc = MakePatternBytes(1500, 0x63);
		const Bytes V11Fallback = MakePatternBytes(77, 0x64);
		const Bytes V11Traverse = MakePatternBytes(33, 0x65);
		BuildPakV11Fixture(
			PaksDir / "pak_v11_enc.pak",
			GuidA,
			KeyA,
			{
				{ "UI/Logo.uasset", V11Logo, 0, 0, true },
				{ "Audio/Track.wem", V11Audio, 1, 4096, true },
				{ "Text/PlainSingleBlock.txt", V11SingleUnenc, 1, 4096, false },
				{ "../../../../Escape/Safe.txt", V11Traverse, 0, 0, true }
			},
			{ "Fallback/Legacy.dat", V11Fallback, 0, 0, true },
			Crypto);

		/* 4. Encrypted IoStore v8 + multi-partition .ucas + UTF-16LE names + non-zero offsetInFirstBlock */
		const auto IoRes = BuildIoStoreFixture(PaksDir / "iostore_enc.utoc", GuidA, KeyA, Crypto);

		/* Run CLI: index (all containers) */
		{
			const std::wstring Cmd = L"\"" + CliExe.wstring() + L"\" index --root \"" + GameRoot.wstring() +
				L"\" --keys \"" + KeysFile.wstring() + L"\" --out \"" + ListingFile.wstring() + L"\"";
			Require(RunProcess(Cmd) == 0, "container_extract index failed");
		}

		/* Validate container-listing.json */
		{
			std::ifstream In(ListingFile, std::ios::binary);
			nlohmann::json Doc;
			In >> Doc;
			Require(Doc["schemaVersion"] == 1, "schemaVersion == 1");
			Require(Doc["containers"].size() == 4, "expected 4 containers in listing");

			std::size_t TotalEntries = 0;
			bool bFoundChineseUtoc = false;
			bool bFoundV11Fallback = false;
			for (const auto& Cont : Doc["containers"])
			{
				Require(Cont["error"].get<std::string>().empty(), "container had parse error: " + Cont["error"].get<std::string>());
				TotalEntries += Cont["entries"].size();
				if (Cont["type"] == "utoc")
				{
					Require(Cont["totalChunks"] == 3, "utoc totalChunks == 3");
					Require(Cont["indexedFiles"] == 2, "utoc indexedFiles == 2");
					Require(Cont["partitionCount"] == 2, "utoc partitionCount == 2");
				}
				for (const auto& E : Cont["entries"])
				{
					const std::string P = E["path"].get<std::string>();
					if (P == "\xE8\xA7\x92\xE8\x89\xB2/\xE7\x99\xBD\xE9\x93\xB6\xE4\xB9\x8B\xE5\x9F\x8E.uasset")
						bFoundChineseUtoc = true;
					if (P == "SilverPalace/Content/Fallback/Legacy.dat")
						bFoundV11Fallback = true;
				}
			}
			Require(TotalEntries == 12, "expected 12 total indexed entries across 4 containers");
			Require(bFoundChineseUtoc, "missing UTF-16LE reconstructed IoStore path");
			Require(bFoundV11Fallback, "missing PAK v11 fallback entry");
		}

		/* Run CLI: index (--include-unencrypted 0) */
		{
			const std::wstring Cmd = L"\"" + CliExe.wstring() + L"\" index --root \"" + GameRoot.wstring() +
				L"\" --keys \"" + KeysFile.wstring() + L"\" --out \"" + ListingEncOnlyFile.wstring() + L"\" --include-unencrypted 0";
			Require(RunProcess(Cmd) == 0, "container_extract index --include-unencrypted 0 failed");
			std::ifstream In(ListingEncOnlyFile, std::ios::binary);
			nlohmann::json Doc;
			In >> Doc;
			Require(Doc["containers"].size() == 3, "expected 3 encrypted-only containers");
		}

		/* Run CLI: search */
		{
			const std::wstring Cmd = L"\"" + CliExe.wstring() + L"\" search --listing \"" + ListingFile.wstring() + L"\" --pattern \"*.uasset\"";
			Require(RunProcess(Cmd) == 0, "container_extract search failed");
		}

		/* Run CLI: extract all indexed assets */
		{
			const std::wstring Cmd = L"\"" + CliExe.wstring() + L"\" extract --root \"" + GameRoot.wstring() +
				L"\" --keys \"" + KeysFile.wstring() + L"\" --out \"" + OutDir.wstring() + L"\" --path \"*\"";
			Require(RunProcess(Cmd) == 0, "container_extract extract * failed");
		}

		/* Run CLI: extract unindexed IoStore chunk by --chunk-id */
		{
			const std::string Chunk2Hex = HexBytes(IoRes.Chunk2Id);
			std::wstring Chunk2W(Chunk2Hex.begin(), Chunk2Hex.end());
			const std::wstring Cmd = L"\"" + CliExe.wstring() + L"\" extract --root \"" + GameRoot.wstring() +
				L"\" --keys \"" + KeysFile.wstring() + L"\" --out \"" + OutDir.wstring() + L"\" --chunk-id " + Chunk2W;
			Require(RunProcess(Cmd) == 0, "container_extract extract --chunk-id failed");
		}

		/* Byte-for-byte verification of EVERY extracted file */
		Require(ReadBinaryFile(OutDir / "Game/Config/Plain.ini") == V8Plain, "v8 plain mismatch");
		Require(ReadBinaryFile(OutDir / "Game/Data/ZstdMulti.bin") == V8Zstd, "v8 zstd mismatch");
		Require(ReadBinaryFile(OutDir / "Game/Data/ZlibData.bin") == V8Zlib, "v8 zlib mismatch");
		Require(ReadBinaryFile(OutDir / "Game/Data/Lz4Data.bin") == V8Lz4, "v8 lz4 mismatch");
		Require(ReadBinaryFile(OutDir / "Game/Unencrypted/Hello.txt") == PlainPakData, "v8 unencrypted mismatch");

		Require(ReadBinaryFile(OutDir / "SilverPalace/Content/UI/Logo.uasset") == V11Logo, "v11 logo mismatch");
		Require(ReadBinaryFile(OutDir / "SilverPalace/Content/Audio/Track.wem") == V11Audio, "v11 audio mismatch");
		Require(ReadBinaryFile(OutDir / "SilverPalace/Content/Text/PlainSingleBlock.txt") == V11SingleUnenc, "v11 single unenc mismatch");
		Require(ReadBinaryFile(OutDir / "SilverPalace/Content/Fallback/Legacy.dat") == V11Fallback, "v11 fallback mismatch");
		Require(ReadBinaryFile(OutDir / "Escape/Safe.txt") == V11Traverse, "v11 sanitized traversal mismatch");
		Require(!std::filesystem::exists(WorkDir / "Escape/Safe.txt"), "path traversal escaped OutDir!");

		Require(ReadBinaryFile(OutDir / "SilverPalace/Content/Mesh.uasset") == IoRes.Chunk0, "utoc chunk0 mismatch");
		Require(ReadBinaryFile(OutDir / L"\u89D2\u8272" / L"\u767D\u94F6\u4E4B\u57CE.uasset") == IoRes.Chunk1, "utoc chunk1 UTF-16 mismatch");

		std::string Chunk2Lower = HexBytes(IoRes.Chunk2Id);
		std::transform(Chunk2Lower.begin(), Chunk2Lower.end(), Chunk2Lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		Require(ReadBinaryFile(OutDir / "__chunks" / (Chunk2Lower + ".bin")) == IoRes.Chunk2, "utoc unindexed chunk2 mismatch");

		std::filesystem::remove_all(WorkDir, Ec);
		std::cout << "ALL CONTAINER PARSER, STREAMING LISTING & EXTRACTOR TESTS PASSED!\n";
		return 0;
	}
	catch (const std::exception& e)
	{
		std::cerr << e.what() << "\n";
		return 1;
	}
}
