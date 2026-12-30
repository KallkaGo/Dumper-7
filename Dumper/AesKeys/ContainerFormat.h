#pragma once

#include <Windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ContainerFormat
{
	using Guid = std::array<std::uint8_t, 16>;
	using Key = std::array<std::uint8_t, 32>;
	using KeyMap = std::map<Guid, Key>;
	using Bytes = std::vector<std::uint8_t>;

	constexpr std::uint64_t MaxIndex = 64ULL * 1024 * 1024;
	constexpr std::uint32_t MaxEntries = 4 * 1024 * 1024;
	constexpr std::uint32_t kNoIndex = (std::numeric_limits<std::uint32_t>::max)();

	enum class State
	{
		Unencrypted,
		Missing,
		Available,
		Verified,
		InvalidKey,
		Error
	};

	struct PakCompressionBlock
	{
		std::uint64_t CompressedStart = 0;
		std::uint64_t CompressedEnd = 0;
	};

	struct IoCompressedBlock
	{
		std::uint64_t Offset = 0;
		std::uint32_t CompressedSize = 0;
		std::uint32_t UncompressedSize = 0;
		std::uint8_t CompressionMethodIndex = 0;
	};

	struct ListingEntry
	{
		std::string Path;
		std::uint64_t Offset = 0;
		std::uint64_t VirtualOffset = 0;
		std::uint64_t Size = 0;
		std::uint64_t UncompressedSize = 0;
		std::uint32_t Codec = 0;
		std::uint32_t BlockCount = 0;
		std::uint32_t FirstBlock = 0;
		std::uint32_t TocIndex = 0;
		std::uint32_t Partition = 0;
		std::uint32_t CompressionBlockSize = 0;
		bool bEncrypted = false;
		bool bDeleted = false;
		bool bHasChunkId = false;
		std::array<std::uint8_t, 12> ChunkId{};
		std::vector<PakCompressionBlock> PakBlocks;
	};

	struct ParsedListing
	{
		std::string MountPoint;
		std::vector<ListingEntry> Entries;
		std::uint32_t TotalChunks = 0;
		std::string Error;
	};

	struct Container
	{
		std::filesystem::path Path;
		Guid Id{};
		bool bEncrypted = false;
		State Status = State::Error;
		std::string Error;
		std::uint64_t IndexOffset = 0;
		std::uint64_t IndexSize = 0;
		std::uint64_t FileSize = 0;
		std::array<std::uint8_t, 20> IndexHash{};
		std::uint32_t Entries = 0;
		bool bPak = false;

		std::uint32_t Version = 0;
		/* Index 0 is always "None"; indices 1..N are the container's compression method names. */
		std::vector<std::string> CompressionMethods;

		/* IoStore (.utoc) metadata */
		std::uint8_t ContainerFlags = 0;
		std::uint32_t BlockCount = 0;
		std::uint32_t MethodCount = 0;
		std::uint32_t MethodSize = 0;
		std::uint32_t CompressionBlockSize = 0;
		std::uint32_t PartitionCount = 1;
		std::uint64_t PartitionSize = 0;
		std::uint64_t ChunkIdsOffset = 0;
		std::uint64_t ChunkOffsetLengthsOffset = 0;
		std::uint64_t CompressionBlocksOffset = 0;
		std::uint64_t CompressionMethodsOffset = 0;
	};

	struct Catalog
	{
		std::vector<Container> Containers;
		std::vector<std::string> ScanErrors;
	};

	/* Reusable BCrypt provider + cached AES-256-ECB key handles for a scan/extraction session. */
	class CryptoContext
	{
	public:
		CryptoContext() = default;
		~CryptoContext();

		CryptoContext(const CryptoContext&) = delete;
		CryptoContext& operator=(const CryptoContext&) = delete;

		void DecryptAesEcbInPlace(std::span<std::uint8_t> Data, const Key& Value);
		void EncryptAesEcbInPlace(std::span<std::uint8_t> Data, const Key& Value);
		std::array<std::uint8_t, 20> Sha1(std::span<const std::uint8_t> Data);

	private:
		void EnsureAes();
		void EnsureSha1();
		BCRYPT_KEY_HANDLE GetKeyHandle(const Key& Value);

		BCRYPT_ALG_HANDLE AesAlg_ = nullptr;
		BCRYPT_ALG_HANDLE Sha1Alg_ = nullptr;
		std::map<Key, BCRYPT_KEY_HANDLE> KeyCache_;
	};

	/* Text / formatting helpers */
	int HexNibble(char Ch) noexcept;
	std::string PathText(const std::filesystem::path& Path);
	std::string GuidText(const Guid& Id);
	std::string KeyText(const Key& Value);
	std::string HexBytes(std::span<const std::uint8_t> Data);
	const char* StateId(State Status) noexcept;
	std::string QuoteJson(std::string_view Text);
	std::string CsvCell(std::string_view Text);
	std::string UtcTimestampNow();
	std::string NormalizeMountAndPath(std::string_view MountPoint, std::string_view RelativePath);
	std::string NormalizeRelativePath(std::string_view Path);

	bool WriteTextFileAtomic(const std::filesystem::path& Path, const std::string& Text);

	/* File / key I/O */
	Bytes ReadFileRange(const std::filesystem::path& Path, std::uint64_t At, std::uint64_t Size, std::uint64_t FileSize, std::uint64_t MaxSize = MaxIndex);
	KeyMap ReadSavedKeys(const std::filesystem::path& File);
	std::string FormatKeysJson(const KeyMap& Keys);

	/* Container inspection, validation and index parsing */
	Container InspectContainer(const std::filesystem::path& Path);
	Catalog DiscoverContainers(const std::filesystem::path& Root);

	bool ValidateIoDirectoryIndex(std::span<const std::uint8_t> Data, std::uint32_t ChunkCount);

	/*
	 * Verifies an encrypted container's key by decrypting and validating its index.
	 * If OutDecryptedIndex is non-null and verification succeeds, receives the decrypted index
	 * bytes so callers can parse the listing without reading or decrypting a second time.
	 */
	void VerifyContainer(Container& C, const Key& Value, CryptoContext& Crypto, Bytes* OutDecryptedIndex = nullptr);

	/*
	 * Parses a verified (or unencrypted) container's file listing.
	 * If PreloadedIndex is non-empty, it is reused directly instead of re-reading/re-decrypting.
	 * If bIncludePakBlocks is true, fills ListingEntry::PakBlocks for .pak entries (needed for extraction).
	 */
	ParsedListing ParseContainerListing(
		const Container& C,
		const Key* OptionalKey,
		CryptoContext& Crypto,
		std::span<const std::uint8_t> PreloadedIndex = {},
		bool bIncludePakBlocks = false);

	/* Reads the full IoStore compression block table for a .utoc container. */
	std::vector<IoCompressedBlock> ReadIoCompressionBlocks(const Container& C);

	/* Computes the partition .ucas path corresponding to a .utoc path and partition index. */
	std::filesystem::path ResolveUcasPartitionPath(const std::filesystem::path& UtocPath, std::uint32_t PartitionIndex);

	/*
	 * Streams container-listing.json directly to OutputPath (via .tmp + MoveFileExW),
	 * parsing containers one at a time and immediately releasing each container's memory.
	 */
	struct ListingExportStats
	{
		std::size_t ContainersWritten = 0;
		std::size_t TotalEntries = 0;
		std::size_t ParseErrors = 0;
	};

	bool StreamContainerListingJson(
		const std::filesystem::path& OutputPath,
		const std::filesystem::path& Root,
		const Catalog& Scan,
		const KeyMap& Keys,
		CryptoContext& Crypto,
		bool bIncludeUnencrypted,
		const std::function<std::span<const std::uint8_t>(std::size_t)>& GetPreloadedIndex = {},
		ListingExportStats* OutStats = nullptr);
}
