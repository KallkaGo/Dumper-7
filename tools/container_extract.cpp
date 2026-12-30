#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "AesKeys/ContainerFormat.h"
#include "Compression/zstd.h"
#include "Json/json.hpp"

using namespace ContainerFormat;

namespace
{
	/* --------------------------------------------------------------------- */
	/* String / glob matching helpers                                        */
	/* --------------------------------------------------------------------- */

	std::string ToLowerAscii(const std::string_view S)
	{
		std::string Out;
		Out.reserve(S.size());
		for (const unsigned char C : S)
			Out.push_back(static_cast<char>(std::tolower(C)));
		return Out;
	}

	bool GlobMatchCI(const std::string_view Pattern, const std::string_view Text)
	{
		const std::string P = ToLowerAscii(Pattern);
		const std::string T = ToLowerAscii(Text);

		std::size_t Pi = 0, Ti = 0, StarPi = std::string::npos, StarTi = 0;
		while (Ti < T.size())
		{
			if (Pi < P.size() && (P[Pi] == '?' || P[Pi] == T[Ti]))
			{
				++Pi;
				++Ti;
			}
			else if (Pi < P.size() && P[Pi] == '*')
			{
				StarPi = Pi++;
				StarTi = Ti;
			}
			else if (StarPi != std::string::npos)
			{
				Pi = StarPi + 1;
				Ti = ++StarTi;
			}
			else
			{
				return false;
			}
		}
		while (Pi < P.size() && P[Pi] == '*')
			++Pi;
		return Pi == P.size();
	}

	bool MatchesPattern(const std::string_view Pattern, const std::string_view Text)
	{
		if (Pattern.empty())
			return true;
		if (Pattern.find('*') != std::string_view::npos || Pattern.find('?') != std::string_view::npos)
			return GlobMatchCI(Pattern, Text);
		return ToLowerAscii(Text).find(ToLowerAscii(Pattern)) != std::string::npos;
	}

	std::filesystem::path Utf8ToPath(const std::string_view S)
	{
		if (S.empty())
			return {};
		const int Needed = MultiByteToWideChar(CP_UTF8, 0, S.data(), static_cast<int>(S.size()), nullptr, 0);
		if (Needed <= 0)
			return std::filesystem::path(S);
		std::wstring Wide(static_cast<std::size_t>(Needed), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, S.data(), static_cast<int>(S.size()), Wide.data(), Needed);
		return std::filesystem::path(std::move(Wide));
	}

	std::filesystem::path SafeJoinOutputPath(const std::filesystem::path& OutRoot, const std::string_view AssetPath)
	{
		std::string Cleaned = NormalizeRelativePath(AssetPath);
		std::vector<std::string> SafeParts;
		std::size_t Start = 0;
		while (Start < Cleaned.size())
		{
			std::size_t End = Cleaned.find('/', Start);
			if (End == std::string::npos)
				End = Cleaned.size();
			std::string Part = Cleaned.substr(Start, End - Start);
			Start = (End < Cleaned.size()) ? End + 1 : Cleaned.size();
			if (Part.empty() || Part == "." || Part == "..")
				continue;
			/* Sanitize Windows-reserved characters and drive colons */
			for (char& Ch : Part)
			{
				const unsigned char U = static_cast<unsigned char>(Ch);
				if (U < 32 || Ch == ':' || Ch == '*' || Ch == '?' || Ch == '"' || Ch == '<' || Ch == '>' || Ch == '|')
					Ch = '_';
			}
			SafeParts.push_back(std::move(Part));
		}
		if (SafeParts.empty())
			throw std::runtime_error("cannot derive safe relative output path");

		std::filesystem::path Target = OutRoot;
		for (const auto& P : SafeParts)
			Target /= Utf8ToPath(P);

		const std::filesystem::path NormRoot = OutRoot.lexically_normal();
		const std::filesystem::path NormTarget = Target.lexically_normal();
		auto RootIt = NormRoot.begin();
		auto TargetIt = NormTarget.begin();
		for (; RootIt != NormRoot.end(); ++RootIt, ++TargetIt)
		{
			if (TargetIt == NormTarget.end() || *RootIt != *TargetIt)
				throw std::runtime_error("refusing path traversal outside output directory");
		}
		return NormTarget;
	}

	/* --------------------------------------------------------------------- */
	/* LZ4 raw block decompressor                                            */
	/* --------------------------------------------------------------------- */

	void DecompressLz4Block(
		const std::span<const std::uint8_t> Src,
		const std::span<std::uint8_t> Dst)
	{
		std::size_t Ip = 0;
		std::size_t Op = 0;
		while (Ip < Src.size())
		{
			const std::uint8_t Token = Src[Ip++];
			std::size_t LitLen = Token >> 4;
			if (LitLen == 15)
			{
				for (;;)
				{
					if (Ip >= Src.size())
						throw std::runtime_error("LZ4 truncated literal length");
					const std::uint8_t Add = Src[Ip++];
					LitLen += Add;
					if (Add != 255)
						break;
				}
			}
			if (LitLen > Src.size() - Ip || LitLen > Dst.size() - Op)
				throw std::runtime_error("LZ4 literal out of bounds");
			if (LitLen > 0)
			{
				std::memcpy(Dst.data() + Op, Src.data() + Ip, LitLen);
				Ip += LitLen;
				Op += LitLen;
			}
			if (Ip >= Src.size())
				break;

			if (Src.size() - Ip < 2)
				throw std::runtime_error("LZ4 truncated match offset");
			const std::size_t Offset = static_cast<std::size_t>(Src[Ip]) | (static_cast<std::size_t>(Src[Ip + 1]) << 8);
			Ip += 2;
			if (Offset == 0 || Offset > Op)
				throw std::runtime_error("LZ4 invalid match offset");

			std::size_t MatchLen = (Token & 0x0F) + 4;
			if ((Token & 0x0F) == 15)
			{
				for (;;)
				{
					if (Ip >= Src.size())
						throw std::runtime_error("LZ4 truncated match length");
					const std::uint8_t Add = Src[Ip++];
					MatchLen += Add;
					if (Add != 255)
						break;
				}
			}
			if (MatchLen > Dst.size() - Op)
				throw std::runtime_error("LZ4 match exceeds output buffer");
			for (std::size_t i = 0; i < MatchLen; ++i)
			{
				Dst[Op] = Dst[Op - Offset];
				++Op;
			}
		}
		if (Op != Dst.size())
			throw std::runtime_error("LZ4 decompressed size mismatch");
	}

	/* --------------------------------------------------------------------- */
	/* Self-contained RFC 1950 / RFC 1951 Zlib / Deflate decompressor        */
	/* --------------------------------------------------------------------- */

	namespace Inflate
	{
		struct BitReader
		{
			const std::uint8_t* Data = nullptr;
			std::size_t Size = 0;
			std::size_t BytePos = 0;
			std::uint32_t BitBuf = 0;
			int BitCount = 0;

			std::uint32_t ReadBits(const int N)
			{
				while (BitCount < N)
				{
					if (BytePos >= Size)
						throw std::runtime_error("deflate unexpected end of input");
					BitBuf |= static_cast<std::uint32_t>(Data[BytePos++]) << BitCount;
					BitCount += 8;
				}
				const std::uint32_t Val = BitBuf & ((1u << N) - 1u);
				BitBuf >>= N;
				BitCount -= N;
				return Val;
			}

			void AlignByte()
			{
				BitBuf = 0;
				BitCount = 0;
			}

			std::uint8_t ReadAlignedByte()
			{
				if (BytePos >= Size)
					throw std::runtime_error("deflate unexpected end of input");
				return Data[BytePos++];
			}
		};

		struct HuffmanTree
		{
			static constexpr int MaxBits = 15;
			std::array<std::uint16_t, MaxBits + 1> Count{};
			std::vector<std::uint16_t> Symbols;

			void Build(const std::span<const std::uint8_t> Lengths)
			{
				Count.fill(0);
				for (const auto Len : Lengths)
				{
					if (Len > MaxBits)
						throw std::runtime_error("deflate invalid Huffman code length");
					if (Len > 0)
						++Count[Len];
				}
				std::array<std::uint16_t, MaxBits + 1> Offsets{};
				std::uint16_t Total = 0;
				for (int Bits = 1; Bits <= MaxBits; ++Bits)
				{
					Offsets[Bits] = Total;
					Total = static_cast<std::uint16_t>(Total + Count[Bits]);
				}
				Symbols.assign(Total, 0);
				for (std::size_t Sym = 0; Sym < Lengths.size(); ++Sym)
				{
					const auto Len = Lengths[Sym];
					if (Len > 0)
						Symbols[Offsets[Len]++] = static_cast<std::uint16_t>(Sym);
				}
			}

			std::uint16_t Decode(BitReader& Br) const
			{
				int Code = 0;
				int First = 0;
				int Index = 0;
				for (int Len = 1; Len <= MaxBits; ++Len)
				{
					Code |= static_cast<int>(Br.ReadBits(1));
					const int Cnt = Count[Len];
					if (Code - Cnt < First)
						return Symbols[static_cast<std::size_t>(Index + (Code - First))];
					Index += Cnt;
					First = (First + Cnt) << 1;
					Code <<= 1;
				}
				throw std::runtime_error("deflate invalid Huffman symbol");
			}
		};

		void InflateRaw(const std::span<const std::uint8_t> Src, const std::span<std::uint8_t> Dst)
		{
			static constexpr std::array<std::uint16_t, 29> kLenBase = {
				3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
				35,43,51,59,67,83,99,115,131,163,195,227,258
			};
			static constexpr std::array<std::uint8_t, 29> kLenExtra = {
				0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
				3,3,3,3,4,4,4,4,5,5,5,5,0
			};
			static constexpr std::array<std::uint16_t, 30> kDistBase = {
				1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
				257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
			};
			static constexpr std::array<std::uint8_t, 30> kDistExtra = {
				0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
				7,7,8,8,9,9,10,10,11,11,12,12,13,13
			};
			static constexpr std::array<std::uint8_t, 19> kCodeLenOrder = {
				16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
			};

			BitReader Br{ Src.data(), Src.size() };
			std::size_t Op = 0;

			bool bFinal = false;
			while (!bFinal)
			{
				bFinal = Br.ReadBits(1) != 0;
				const std::uint32_t BType = Br.ReadBits(2);
				if (BType == 0)
				{
					Br.AlignByte();
					const std::uint16_t Len = static_cast<std::uint16_t>(Br.ReadAlignedByte()) |
						(static_cast<std::uint16_t>(Br.ReadAlignedByte()) << 8);
					const std::uint16_t NLen = static_cast<std::uint16_t>(Br.ReadAlignedByte()) |
						(static_cast<std::uint16_t>(Br.ReadAlignedByte()) << 8);
					if (static_cast<std::uint16_t>(~Len) != NLen)
						throw std::runtime_error("deflate invalid stored block length");
					if (Len > Br.Size - Br.BytePos || Len > Dst.size() - Op)
						throw std::runtime_error("deflate stored block out of bounds");
					if (Len > 0)
					{
						std::memcpy(Dst.data() + Op, Br.Data + Br.BytePos, Len);
						Br.BytePos += Len;
						Op += Len;
					}
				}
				else if (BType == 1 || BType == 2)
				{
					HuffmanTree LitLenTree;
					HuffmanTree DistTree;
					if (BType == 1)
					{
						std::array<std::uint8_t, 288> LitLens{};
						for (int i = 0; i <= 143; ++i) LitLens[i] = 8;
						for (int i = 144; i <= 255; ++i) LitLens[i] = 9;
						for (int i = 256; i <= 279; ++i) LitLens[i] = 7;
						for (int i = 280; i <= 287; ++i) LitLens[i] = 8;
						LitLenTree.Build(LitLens);

						std::array<std::uint8_t, 32> DistLens{};
						DistLens.fill(5);
						DistTree.Build(DistLens);
					}
					else
					{
						const std::uint32_t HLit = Br.ReadBits(5) + 257;
						const std::uint32_t HDist = Br.ReadBits(5) + 1;
						const std::uint32_t HCLen = Br.ReadBits(4) + 4;
						if (HLit > 286 || HDist > 30)
							throw std::runtime_error("deflate invalid dynamic header");

						std::array<std::uint8_t, 19> CodeLens{};
						for (std::uint32_t i = 0; i < HCLen; ++i)
							CodeLens[kCodeLenOrder[i]] = static_cast<std::uint8_t>(Br.ReadBits(3));
						HuffmanTree CodeLenTree;
						CodeLenTree.Build(CodeLens);

						std::vector<std::uint8_t> AllLens;
						AllLens.reserve(HLit + HDist);
						while (AllLens.size() < HLit + HDist)
						{
							const std::uint16_t Sym = CodeLenTree.Decode(Br);
							if (Sym < 16)
							{
								AllLens.push_back(static_cast<std::uint8_t>(Sym));
							}
							else if (Sym == 16)
							{
								if (AllLens.empty())
									throw std::runtime_error("deflate invalid repeat code");
								const std::uint8_t Prev = AllLens.back();
								const std::uint32_t Rep = Br.ReadBits(2) + 3;
								for (std::uint32_t r = 0; r < Rep && AllLens.size() < HLit + HDist; ++r)
									AllLens.push_back(Prev);
							}
							else if (Sym == 17)
							{
								const std::uint32_t Rep = Br.ReadBits(3) + 3;
								for (std::uint32_t r = 0; r < Rep && AllLens.size() < HLit + HDist; ++r)
									AllLens.push_back(0);
							}
							else if (Sym == 18)
							{
								const std::uint32_t Rep = Br.ReadBits(7) + 11;
								for (std::uint32_t r = 0; r < Rep && AllLens.size() < HLit + HDist; ++r)
									AllLens.push_back(0);
							}
							else
							{
								throw std::runtime_error("deflate invalid code length symbol");
							}
						}
						LitLenTree.Build(std::span<const std::uint8_t>(AllLens).first(HLit));
						DistTree.Build(std::span<const std::uint8_t>(AllLens).subspan(HLit, HDist));
					}

					for (;;)
					{
						const std::uint16_t Sym = LitLenTree.Decode(Br);
						if (Sym < 256)
						{
							if (Op >= Dst.size())
								throw std::runtime_error("deflate literal exceeds output buffer");
							Dst[Op++] = static_cast<std::uint8_t>(Sym);
						}
						else if (Sym == 256)
						{
							break;
						}
						else
						{
							const std::uint32_t LenIdx = Sym - 257;
							if (LenIdx >= kLenBase.size())
								throw std::runtime_error("deflate invalid length symbol");
							const std::size_t MatchLen = kLenBase[LenIdx] + Br.ReadBits(kLenExtra[LenIdx]);
							const std::uint16_t DistSym = DistTree.Decode(Br);
							if (DistSym >= kDistBase.size())
								throw std::runtime_error("deflate invalid distance symbol");
							const std::size_t Dist = kDistBase[DistSym] + Br.ReadBits(kDistExtra[DistSym]);
							if (Dist == 0 || Dist > Op || MatchLen > Dst.size() - Op)
								throw std::runtime_error("deflate match out of bounds");
							for (std::size_t i = 0; i < MatchLen; ++i)
							{
								Dst[Op] = Dst[Op - Dist];
								++Op;
							}
						}
					}
				}
				else
				{
					throw std::runtime_error("deflate invalid block type");
				}
			}

			if (Op != Dst.size())
				throw std::runtime_error("deflate decompressed size mismatch");
		}

		void DecompressZlib(const std::span<const std::uint8_t> Src, const std::span<std::uint8_t> Dst)
		{
			if (Src.size() >= 6)
			{
				const std::uint8_t Cmf = Src[0];
				const std::uint8_t Flg = Src[1];
				if ((Cmf & 0x0F) == 8 && ((static_cast<std::uint32_t>(Cmf) * 256u + Flg) % 31u) == 0)
				{
					std::size_t HeaderLen = 2;
					if (Flg & 0x20)
						HeaderLen += 4;
					if (HeaderLen + 4 <= Src.size())
					{
						InflateRaw(Src.subspan(HeaderLen, Src.size() - HeaderLen - 4), Dst);
						return;
					}
				}
			}
			InflateRaw(Src, Dst);
		}
	}

	/* --------------------------------------------------------------------- */
	/* Dynamic Oodle loader                                                  */
	/* --------------------------------------------------------------------- */

	class OodleLoader
	{
	public:
		using DecompressFn = std::int64_t(__cdecl*)(
			const void* CompBuf,
			std::int64_t CompBufSize,
			void* RawBuf,
			std::int64_t RawLen,
			int FuzzSafe,
			int CheckCRC,
			int Verbosity,
			void* DecBufBase,
			std::int64_t DecBufSize,
			void* FpCallback,
			void* CallbackUserData,
			void* DecoderMemory,
			std::int64_t DecoderMemorySize,
			int ThreadPhase);

		~OodleLoader()
		{
			if (Module_)
				FreeLibrary(Module_);
		}

		bool TryLoad(const std::filesystem::path& ExplicitDll, const std::filesystem::path& GameRoot)
		{
			if (Fn_)
				return true;

			std::vector<std::filesystem::path> Candidates;
			if (!ExplicitDll.empty())
				Candidates.push_back(ExplicitDll);

			auto AddOodleInDir = [&Candidates](const std::filesystem::path& Dir)
			{
				std::error_code Ec;
				if (Dir.empty() || !std::filesystem::exists(Dir, Ec) || Ec)
					return;
				std::vector<std::filesystem::path> Found;
				for (const auto& Entry : std::filesystem::directory_iterator(Dir, Ec))
				{
					if (Ec)
						break;
					const auto Name = ToLowerAscii(PathText(Entry.path().filename()));
					if (Name.rfind("oo2core_", 0) == 0 && Name.size() > 10 && Name.substr(Name.size() - 4) == ".dll")
						Found.push_back(Entry.path());
				}
				std::sort(Found.rbegin(), Found.rend());
				for (auto& P : Found)
					Candidates.push_back(std::move(P));
			};

			wchar_t SelfPath[MAX_PATH] = {};
			if (GetModuleFileNameW(nullptr, SelfPath, MAX_PATH) > 0)
				AddOodleInDir(std::filesystem::path(SelfPath).parent_path());

			if (!GameRoot.empty())
			{
				AddOodleInDir(GameRoot / "Binaries" / "Win64");
				AddOodleInDir(GameRoot / "Engine" / "Binaries" / "Win64");
				AddOodleInDir(GameRoot.parent_path() / "Engine" / "Binaries" / "Win64");
			}

			for (const auto& Candidate : Candidates)
			{
				HMODULE Mod = LoadLibraryW(Candidate.c_str());
				if (!Mod)
					continue;
				auto* Sym = reinterpret_cast<DecompressFn>(GetProcAddress(Mod, "OodleLZ_Decompress"));
				if (Sym)
				{
					Module_ = Mod;
					Fn_ = Sym;
					LoadedPath_ = Candidate;
					return true;
				}
				FreeLibrary(Mod);
			}
			return false;
		}

		void Decompress(const std::span<const std::uint8_t> Src, const std::span<std::uint8_t> Dst) const
		{
			if (!Fn_)
				throw std::runtime_error("Oodle-compressed block requires oo2core_*_win64.dll (pass --oodle <path>)");
			const std::int64_t Dec = Fn_(
				Src.data(),
				static_cast<std::int64_t>(Src.size()),
				Dst.data(),
				static_cast<std::int64_t>(Dst.size()),
				1, 0, 0, nullptr, 0, nullptr, nullptr, nullptr, 0, 3);
			if (Dec != static_cast<std::int64_t>(Dst.size()))
				throw std::runtime_error("OodleLZ_Decompress failed (returned " + std::to_string(Dec) + ")");
		}

		const std::filesystem::path& LoadedPath() const noexcept { return LoadedPath_; }

	private:
		HMODULE Module_ = nullptr;
		DecompressFn Fn_ = nullptr;
		std::filesystem::path LoadedPath_;
	};

	void DecompressBlock(
		const std::string_view MethodName,
		const std::span<const std::uint8_t> Src,
		const std::span<std::uint8_t> Dst,
		OodleLoader& Oodle,
		const std::filesystem::path& ExplicitOodle,
		const std::filesystem::path& GameRoot)
	{
		const std::string Lower = ToLowerAscii(MethodName);
		if (Lower.empty() || Lower == "none")
		{
			if (Src.size() != Dst.size())
				throw std::runtime_error("raw block size mismatch");
			if (!Src.empty())
				std::memcpy(Dst.data(), Src.data(), Src.size());
			return;
		}
		if (Lower == "zstd")
		{
			const std::size_t Res = ZSTD_decompress(Dst.data(), Dst.size(), Src.data(), Src.size());
			if (ZSTD_isError(Res) || Res != Dst.size())
				throw std::runtime_error(std::string("ZSTD_decompress failed: ") + ZSTD_getErrorName(Res));
			return;
		}
		if (Lower == "zlib" || Lower == "gzip")
		{
			Inflate::DecompressZlib(Src, Dst);
			return;
		}
		if (Lower == "lz4")
		{
			DecompressLz4Block(Src, Dst);
			return;
		}
		if (Lower == "oodle")
		{
			Oodle.TryLoad(ExplicitOodle, GameRoot);
			Oodle.Decompress(Src, Dst);
			return;
		}
		throw std::runtime_error("unsupported compression method: " + std::string(MethodName));
	}

	/* --------------------------------------------------------------------- */
	/* Asset extraction for .pak and .utoc/.ucas                             */
	/* --------------------------------------------------------------------- */

	Bytes ExtractPakEntry(
		const Container& C,
		const ListingEntry& Entry,
		const Key* OptionalKey,
		CryptoContext& Crypto,
		OodleLoader& Oodle,
		const std::filesystem::path& ExplicitOodle,
		const std::filesystem::path& GameRoot)
	{
		if (Entry.UncompressedSize == 0)
			return {};

		if (Entry.Codec == 0)
		{
			constexpr std::uint64_t InlineHeaderSize = 53;
			const std::uint64_t ReadSize = Entry.bEncrypted ? ((Entry.Size + 15ULL) & ~15ULL) : Entry.Size;
			Bytes Raw = ReadFileRange(C.Path, Entry.Offset + InlineHeaderSize, ReadSize, C.FileSize, 2ULL * 1024 * 1024 * 1024);
			if (Entry.bEncrypted)
			{
				if (!OptionalKey)
					throw std::runtime_error("missing AES key for encrypted pak entry");
				Crypto.DecryptAesEcbInPlace(Raw, *OptionalKey);
				Raw.resize(static_cast<std::size_t>(Entry.Size));
			}
			return Raw;
		}

		if (Entry.Codec >= C.CompressionMethods.size())
			throw std::runtime_error("pak entry references unknown compression method index");
		const std::string& Method = C.CompressionMethods[Entry.Codec];
		if (Entry.PakBlocks.empty())
			throw std::runtime_error("pak compressed entry has no block table");

		Bytes Output(static_cast<std::size_t>(Entry.UncompressedSize));
		std::uint64_t OutOffset = 0;
		const std::uint64_t BlockCap = Entry.CompressionBlockSize > 0 ? Entry.CompressionBlockSize : Entry.UncompressedSize;

		for (const auto& Blk : Entry.PakBlocks)
		{
			const std::uint64_t CompLen = Blk.CompressedEnd - Blk.CompressedStart;
			const std::uint64_t ReadLen = Entry.bEncrypted ? ((CompLen + 15ULL) & ~15ULL) : CompLen;
			Bytes CompBuf = ReadFileRange(C.Path, Entry.Offset + Blk.CompressedStart, ReadLen, C.FileSize, 256ULL * 1024 * 1024);
			if (Entry.bEncrypted)
			{
				if (!OptionalKey)
					throw std::runtime_error("missing AES key for encrypted pak block");
				Crypto.DecryptAesEcbInPlace(CompBuf, *OptionalKey);
			}

			const std::uint64_t Remaining = Entry.UncompressedSize - OutOffset;
			const std::size_t OutLen = static_cast<std::size_t>((std::min)(BlockCap, Remaining));
			DecompressBlock(
				Method,
				std::span<const std::uint8_t>(CompBuf).first(static_cast<std::size_t>(CompLen)),
				std::span<std::uint8_t>(Output).subspan(static_cast<std::size_t>(OutOffset), OutLen),
				Oodle,
				ExplicitOodle,
				GameRoot);
			OutOffset += OutLen;
		}
		if (OutOffset != Entry.UncompressedSize)
			throw std::runtime_error("pak entry decompressed length mismatch");
		return Output;
	}

	Bytes ExtractIoStoreChunk(
		const Container& C,
		const std::uint64_t VirtualOffset,
		const std::uint64_t UncompressedLen,
		const std::vector<IoCompressedBlock>& Blocks,
		const Key* OptionalKey,
		CryptoContext& Crypto,
		OodleLoader& Oodle,
		const std::filesystem::path& ExplicitOodle,
		const std::filesystem::path& GameRoot)
	{
		if (UncompressedLen == 0)
			return {};
		if (C.CompressionBlockSize == 0)
			throw std::runtime_error("IoStore container has zero CompressionBlockSize");

		const std::uint64_t FirstBlock = VirtualOffset / C.CompressionBlockSize;
		const std::uint64_t LastBlock = (VirtualOffset + UncompressedLen - 1ULL) / C.CompressionBlockSize;
		const std::uint64_t OffsetInFirst = VirtualOffset % C.CompressionBlockSize;
		if (LastBlock >= Blocks.size())
			throw std::runtime_error("IoStore block range out of bounds");

		Bytes Output(static_cast<std::size_t>(UncompressedLen));
		std::uint64_t Written = 0;

		struct OpenPartition
		{
			std::ifstream Stream;
			std::uint64_t Size = 0;
		};
		std::map<std::uint32_t, OpenPartition> Partitions;

		for (std::uint64_t b = FirstBlock; b <= LastBlock; ++b)
		{
			const auto& Blk = Blocks[static_cast<std::size_t>(b)];
			std::uint32_t PartIdx = 0;
			std::uint64_t LocalOff = Blk.Offset;
			if (C.PartitionCount > 1 && C.PartitionSize > 0)
			{
				PartIdx = static_cast<std::uint32_t>(Blk.Offset / C.PartitionSize);
				LocalOff = Blk.Offset % C.PartitionSize;
			}

			auto It = Partitions.find(PartIdx);
			if (It == Partitions.end())
			{
				const auto UcasPath = ResolveUcasPartitionPath(C.Path, PartIdx);
				std::error_code Ec;
				const auto UcasSize = std::filesystem::file_size(UcasPath, Ec);
				if (Ec)
					throw std::runtime_error("missing .ucas partition: " + PathText(UcasPath));
				std::ifstream Stream(UcasPath, std::ios::binary);
				if (!Stream)
					throw std::runtime_error("cannot open .ucas partition: " + PathText(UcasPath));
				It = Partitions.emplace(PartIdx, OpenPartition{ std::move(Stream), UcasSize }).first;
			}

			const std::uint64_t ReadSize = C.bEncrypted
				? ((static_cast<std::uint64_t>(Blk.CompressedSize) + 15ULL) & ~15ULL)
				: static_cast<std::uint64_t>(Blk.CompressedSize);
			if (LocalOff > It->second.Size || ReadSize > It->second.Size - LocalOff)
				throw std::runtime_error("IoStore block outside .ucas partition bounds");

			Bytes CompBuf(static_cast<std::size_t>(ReadSize));
			It->second.Stream.seekg(static_cast<std::streamoff>(LocalOff));
			if (ReadSize && !It->second.Stream.read(reinterpret_cast<char*>(CompBuf.data()), static_cast<std::streamsize>(ReadSize)))
				throw std::runtime_error("failed reading .ucas block");

			if (C.bEncrypted)
			{
				if (!OptionalKey)
					throw std::runtime_error("missing AES key for encrypted .ucas block");
				Crypto.DecryptAesEcbInPlace(CompBuf, *OptionalKey);
			}

			if (Blk.CompressionMethodIndex >= C.CompressionMethods.size())
				throw std::runtime_error("IoStore block references unknown compression method");
			const std::string& Method = C.CompressionMethods[Blk.CompressionMethodIndex];

			Bytes UncompBlock(Blk.UncompressedSize);
			DecompressBlock(
				Method,
				std::span<const std::uint8_t>(CompBuf).first(Blk.CompressedSize),
				UncompBlock,
				Oodle,
				ExplicitOodle,
				GameRoot);

			const std::uint64_t SliceStart = (b == FirstBlock) ? OffsetInFirst : 0;
			if (SliceStart > UncompBlock.size())
				throw std::runtime_error("IoStore offsetInFirstBlock exceeds decompressed block size");
			const std::uint64_t Available = UncompBlock.size() - SliceStart;
			const std::uint64_t Need = UncompressedLen - Written;
			const std::size_t CopyLen = static_cast<std::size_t>((std::min)(Available, Need));
			std::memcpy(Output.data() + Written, UncompBlock.data() + SliceStart, CopyLen);
			Written += CopyLen;
		}

		if (Written != UncompressedLen)
			throw std::runtime_error("IoStore chunk decompressed length mismatch");
		return Output;
	}

	/* --------------------------------------------------------------------- */
	/* CLI argument parsing & subcommands                                    */
	/* --------------------------------------------------------------------- */

	void PrintUsage()
	{
		std::cerr
			<< "Usage:\n"
			<< "  container_extract index   --root <game_root> [--keys <aes-keys.json>] --out <container-listing.json> [--include-unencrypted 0|1]\n"
			<< "  container_extract search  --listing <container-listing.json> [--pattern <glob_or_substr>] [--chunk-id <hex>] [--container <substr>] [--limit <n>]\n"
			<< "  container_extract extract --root <game_root> [--keys <aes-keys.json>] --out <dir> [--path <glob_or_substr>] [--chunk-id <hex>] [--container <substr>] [--oodle <oo2core.dll>] [--include-unencrypted 0|1] [--limit <n>]\n";
	}

	struct Args
	{
		std::string Command;
		std::filesystem::path Root;
		std::filesystem::path KeysPath;
		std::filesystem::path ListingPath;
		std::filesystem::path OutPath;
		std::filesystem::path OodlePath;
		std::string Pattern;
		std::string ChunkIdHex;
		std::string ContainerFilter;
		bool bIncludeUnencrypted = true;
		std::size_t Limit = 0;
	};

	bool ParseArgs(const int Argc, char** Argv, Args& Out)
	{
		if (Argc < 2)
			return false;
		Out.Command = Argv[1];
		for (int i = 2; i < Argc; ++i)
		{
			const std::string_view Flag = Argv[i];
			auto NextValue = [&]() -> std::string
			{
				if (i + 1 >= Argc)
					throw std::runtime_error("missing value for " + std::string(Flag));
				return Argv[++i];
			};
			if (Flag == "--root") Out.Root = Utf8ToPath(NextValue());
			else if (Flag == "--keys") Out.KeysPath = Utf8ToPath(NextValue());
			else if (Flag == "--listing") Out.ListingPath = Utf8ToPath(NextValue());
			else if (Flag == "--out") Out.OutPath = Utf8ToPath(NextValue());
			else if (Flag == "--oodle") Out.OodlePath = Utf8ToPath(NextValue());
			else if (Flag == "--pattern" || Flag == "--path") Out.Pattern = NextValue();
			else if (Flag == "--chunk-id") Out.ChunkIdHex = ToLowerAscii(NextValue());
			else if (Flag == "--container") Out.ContainerFilter = NextValue();
			else if (Flag == "--include-unencrypted") Out.bIncludeUnencrypted = (NextValue() != "0");
			else if (Flag == "--limit") Out.Limit = std::stoull(NextValue());
			else if (Flag == "-h" || Flag == "--help") return false;
			else throw std::runtime_error("unknown argument: " + std::string(Flag));
		}
		return true;
	}

	int RunIndex(const Args& A)
	{
		if (A.Root.empty() || A.OutPath.empty())
		{
			std::cerr << "index requires --root and --out\n";
			return 2;
		}
		CryptoContext Crypto;
		Catalog Scan = DiscoverContainers(A.Root);
		KeyMap Keys = A.KeysPath.empty() ? KeyMap{} : ReadSavedKeys(A.KeysPath);

		std::map<std::size_t, Bytes> DecryptedCache;
		std::size_t CachedBytes = 0;
		constexpr std::size_t Budget = 64ULL * 1024 * 1024;

		for (std::size_t i = 0; i < Scan.Containers.size(); ++i)
		{
			auto& C = Scan.Containers[i];
			if (!C.bEncrypted || C.Status == State::Error)
				continue;
			const auto It = Keys.find(C.Id);
			if (It == Keys.end())
			{
				C.Status = State::Missing;
				continue;
			}
			try
			{
				Bytes Dec;
				const bool bWantCache = CachedBytes + C.IndexSize <= Budget;
				VerifyContainer(C, It->second, Crypto, bWantCache ? &Dec : nullptr);
				if (bWantCache && C.Status == State::Verified && !Dec.empty())
				{
					CachedBytes += Dec.size();
					DecryptedCache.emplace(i, std::move(Dec));
				}
			}
			catch (const std::exception& e)
			{
				C.Status = State::Error;
				C.Error = e.what();
			}
		}

		ListingExportStats Stats{};
		Bytes CurrentBuf;
		const bool bOk = StreamContainerListingJson(
			A.OutPath,
			A.Root,
			Scan,
			Keys,
			Crypto,
			A.bIncludeUnencrypted,
			[&DecryptedCache, &CurrentBuf](const std::size_t Idx) -> std::span<const std::uint8_t>
			{
				CurrentBuf.clear();
				const auto It = DecryptedCache.find(Idx);
				if (It != DecryptedCache.end())
				{
					CurrentBuf = std::move(It->second);
					DecryptedCache.erase(It);
				}
				return CurrentBuf;
			},
			&Stats);

		if (!bOk)
		{
			std::cerr << "failed to write listing: " << PathText(A.OutPath) << "\n";
			return 1;
		}
		std::cout << "Wrote " << PathText(A.OutPath)
		          << " (containers=" << Stats.ContainersWritten
		          << ", entries=" << Stats.TotalEntries
		          << ", parseErrors=" << Stats.ParseErrors << ")\n";
		return 0;
	}

	int RunSearch(const Args& A)
	{
		if (A.ListingPath.empty())
		{
			std::cerr << "search requires --listing\n";
			return 2;
		}
		std::ifstream In(A.ListingPath, std::ios::binary);
		if (!In)
		{
			std::cerr << "cannot open listing: " << PathText(A.ListingPath) << "\n";
			return 1;
		}
		nlohmann::json Doc;
		In >> Doc;
		if (!Doc.is_object() || !Doc.contains("containers") || !Doc["containers"].is_array())
		{
			std::cerr << "invalid container-listing.json format\n";
			return 1;
		}

		std::size_t Matches = 0;
		for (const auto& Cont : Doc["containers"])
		{
			const std::string ContPath = Cont.value("path", "");
			if (!MatchesPattern(A.ContainerFilter, ContPath))
				continue;
			const auto& Methods = Cont["compressionMethods"];
			if (!Cont.contains("entries") || !Cont["entries"].is_array())
				continue;

			for (const auto& Entry : Cont["entries"])
			{
				const std::string EntryPath = Entry.value("path", "");
				const std::string ChunkId = ToLowerAscii(Entry.value("chunkId", ""));
				if (!A.Pattern.empty() && !MatchesPattern(A.Pattern, EntryPath))
					continue;
				if (!A.ChunkIdHex.empty() && ChunkId != A.ChunkIdHex)
					continue;

				const std::uint32_t CodecIdx = Entry.value("codec", 0u);
				std::string CodecName = "None";
				if (Methods.is_array() && CodecIdx < Methods.size() && Methods[CodecIdx].is_string())
					CodecName = Methods[CodecIdx].get<std::string>();

				std::cout << ContPath << '\t'
				          << EntryPath << '\t'
				          << "offset=" << Entry.value("offset", 0ULL) << '\t'
				          << "size=" << Entry.value("size", 0ULL) << '\t'
				          << "uncompressed=" << Entry.value("uncompressedSize", 0ULL) << '\t'
				          << "codec=" << CodecName << '\t'
				          << "encrypted=" << (Entry.value("encrypted", false) ? "true" : "false");
				if (!ChunkId.empty())
					std::cout << "\tchunkId=" << ChunkId;
				std::cout << '\n';

				++Matches;
				if (A.Limit > 0 && Matches >= A.Limit)
					return 0;
			}
		}
		std::cerr << "Matches: " << Matches << "\n";
		return 0;
	}

	int RunExtract(const Args& A)
	{
		if (A.Root.empty() || A.OutPath.empty())
		{
			std::cerr << "extract requires --root and --out\n";
			return 2;
		}
		if (A.Pattern.empty() && A.ChunkIdHex.empty() && A.ContainerFilter.empty())
		{
			std::cerr << "extract requires at least one filter (--path, --chunk-id, or --container)\n";
			return 2;
		}

		CryptoContext Crypto;
		OodleLoader Oodle;
		Catalog Scan = DiscoverContainers(A.Root);
		KeyMap Keys = A.KeysPath.empty() ? KeyMap{} : ReadSavedKeys(A.KeysPath);

		std::size_t Extracted = 0;
		std::size_t Failed = 0;

		for (auto& C : Scan.Containers)
		{
			if (C.Status == State::Error)
				continue;
			if (!C.bEncrypted && !A.bIncludeUnencrypted)
				continue;

			const auto RelPath = C.Path.lexically_relative(A.Root);
			const std::string DisplayCont = RelPath.empty() ? PathText(C.Path) : PathText(RelPath);
			if (!MatchesPattern(A.ContainerFilter, DisplayCont))
				continue;

			const Key* FoundKey = nullptr;
			Bytes DecryptedIndex;
			if (C.bEncrypted)
			{
				const auto It = Keys.find(C.Id);
				if (It == Keys.end())
					continue;
				FoundKey = &It->second;
				try
				{
					VerifyContainer(C, *FoundKey, Crypto, &DecryptedIndex);
				}
				catch (...)
				{
					continue;
				}
				if (C.Status != State::Verified)
					continue;
			}

			ParsedListing Parsed;
			try
			{
				Parsed = ParseContainerListing(C, FoundKey, Crypto, DecryptedIndex, /*bIncludePakBlocks=*/true);
			}
			catch (const std::exception& e)
			{
				std::cerr << "[error] parse " << DisplayCont << ": " << e.what() << "\n";
				++Failed;
				continue;
			}

			std::vector<IoCompressedBlock> IoBlocks;
			bool bIoBlocksLoaded = false;

			auto WriteExtracted = [&](const std::string_view LogicalPath, const Bytes& Data)
			{
				const auto Dest = SafeJoinOutputPath(A.OutPath, LogicalPath);
				std::error_code Ec;
				std::filesystem::create_directories(Dest.parent_path(), Ec);
				std::ofstream Out(Dest, std::ios::binary | std::ios::trunc);
				if (!Out)
					throw std::runtime_error("cannot write output file: " + PathText(Dest));
				if (!Data.empty())
					Out.write(reinterpret_cast<const char*>(Data.data()), static_cast<std::streamsize>(Data.size()));
				if (!Out)
					throw std::runtime_error("failed writing output file: " + PathText(Dest));
				std::cout << "Extracted " << LogicalPath << " (" << Data.size() << " bytes) -> " << PathText(Dest) << "\n";
			};

			bool bChunkMatchedByEntry = false;
			for (const auto& Entry : Parsed.Entries)
			{
				const std::string EntryChunkId = Entry.bHasChunkId ? ToLowerAscii(HexBytes(Entry.ChunkId)) : "";
				if (!A.Pattern.empty() && !MatchesPattern(A.Pattern, Entry.Path))
					continue;
				if (!A.ChunkIdHex.empty() && EntryChunkId != A.ChunkIdHex)
					continue;
				if (!A.ChunkIdHex.empty())
					bChunkMatchedByEntry = true;

				try
				{
					Bytes Payload;
					if (C.bPak)
					{
						Payload = ExtractPakEntry(C, Entry, FoundKey, Crypto, Oodle, A.OodlePath, A.Root);
					}
					else
					{
						if (!bIoBlocksLoaded)
						{
							IoBlocks = ReadIoCompressionBlocks(C);
							bIoBlocksLoaded = true;
						}
						Payload = ExtractIoStoreChunk(
							C,
							Entry.VirtualOffset,
							Entry.UncompressedSize,
							IoBlocks,
							FoundKey,
							Crypto,
							Oodle,
							A.OodlePath,
							A.Root);
					}
					WriteExtracted(Entry.Path, Payload);
					++Extracted;
					if (A.Limit > 0 && Extracted >= A.Limit)
						return Failed ? 1 : 0;
				}
				catch (const std::exception& e)
				{
					std::cerr << "[error] extract " << Entry.Path << " from " << DisplayCont << ": " << e.what() << "\n";
					++Failed;
				}
			}

			/* Fallback: direct unindexed IoStore chunk extraction by --chunk-id */
			if (!C.bPak && !A.ChunkIdHex.empty() && !bChunkMatchedByEntry && A.Pattern.empty() && C.Entries > 0)
			{
				const Bytes ChunkIdsBuf = ReadFileRange(C.Path, C.ChunkIdsOffset, static_cast<std::uint64_t>(C.Entries) * 12, C.FileSize, 256ULL * 1024 * 1024);
				const Bytes OffsetLengthsBuf = ReadFileRange(C.Path, C.ChunkOffsetLengthsOffset, static_cast<std::uint64_t>(C.Entries) * 10, C.FileSize, 256ULL * 1024 * 1024);
				for (std::uint32_t idx = 0; idx < C.Entries; ++idx)
				{
					const auto IdSpan = std::span<const std::uint8_t>(ChunkIdsBuf).subspan(static_cast<std::size_t>(idx) * 12, 12);
					if (ToLowerAscii(HexBytes(IdSpan)) != A.ChunkIdHex)
						continue;
					try
					{
						if (!bIoBlocksLoaded)
						{
							IoBlocks = ReadIoCompressionBlocks(C);
							bIoBlocksLoaded = true;
						}
						const std::size_t OlPos = static_cast<std::size_t>(idx) * 10;
						auto ReadU40BE = [&](const std::size_t Off) -> std::uint64_t
						{
							return (static_cast<std::uint64_t>(OffsetLengthsBuf[Off + 0]) << 32) |
							       (static_cast<std::uint64_t>(OffsetLengthsBuf[Off + 1]) << 24) |
							       (static_cast<std::uint64_t>(OffsetLengthsBuf[Off + 2]) << 16) |
							       (static_cast<std::uint64_t>(OffsetLengthsBuf[Off + 3]) << 8) |
							       static_cast<std::uint64_t>(OffsetLengthsBuf[Off + 4]);
						};
						const std::uint64_t VOff = ReadU40BE(OlPos);
						const std::uint64_t ULen = ReadU40BE(OlPos + 5);
						Bytes Payload = ExtractIoStoreChunk(C, VOff, ULen, IoBlocks, FoundKey, Crypto, Oodle, A.OodlePath, A.Root);
						WriteExtracted("__chunks/" + A.ChunkIdHex + ".bin", Payload);
						++Extracted;
					}
					catch (const std::exception& e)
					{
						std::cerr << "[error] extract chunk " << A.ChunkIdHex << ": " << e.what() << "\n";
						++Failed;
					}
				}
			}
		}

		std::cerr << "Done: extracted=" << Extracted << ", failed=" << Failed << "\n";
		return Failed ? 1 : 0;
	}
}

int main(int Argc, char** Argv)
{
	try
	{
		Args A;
		if (!ParseArgs(Argc, Argv, A))
		{
			PrintUsage();
			return 2;
		}
		if (A.Command == "index") return RunIndex(A);
		if (A.Command == "search") return RunSearch(A);
		if (A.Command == "extract") return RunExtract(A);

		std::cerr << "Unknown command: " << A.Command << "\n";
		PrintUsage();
		return 2;
	}
	catch (const std::exception& e)
	{
		std::cerr << "Error: " << e.what() << "\n";
		return 1;
	}
}
