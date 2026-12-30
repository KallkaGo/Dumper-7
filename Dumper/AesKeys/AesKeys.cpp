#include "AesKeys.h"

#include <Windows.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "ContainerFormat.h"
#include "Platform.h"
#include "Settings.h"

/*
 * Ported from Backlane (https://github.com/CarolBcsi/Backlane):
 *   plugins/AesKeys/native_keys.cpp                     - native TryGetKey provider
 *   plugins/AesKeys/profile/compatibility.profile.json - SilverPalace signatures/layout
 *   plugins/AesKeys/catalog.cpp                        - container index parsing and exports
 *
 * The signatures and ABI below match SilverPalaceClient-Win64-Shipping.exe. If the game
 * updates and the pattern stops matching, refresh kKeyQueryPattern, the two prologues and
 * the manager instruction offsets from Backlane's compatibility profile.
 */
namespace
{
	using namespace ContainerFormat;

	constexpr std::size_t kDecryptedIndexCacheBudget = 64ULL * 1024 * 1024;

	/* Caller containing both calls: +13 calls the singleton getter, +29 calls the key lookup. */
	constexpr const char* kKeyQueryPattern =
		"0F 57 C0 0F 11 44 24 30 0F 11 44 24 40 E8 ?? ?? ?? ?? 4C 8D 44 24 30 48 8B D3 48 8B C8 E8 ?? ?? ?? ?? "
		"84 C0 0F 85 ?? ?? ?? ?? 8B 43 0C 0B 43 08 0B 43 04 0B 03 75 ?? E8 ?? ?? ?? ?? 83 78 08 00 74 ?? "
		"48 8B 08 48 85 C9 74 ?? 48 8B 01 FF 50 30 84 C0 74 ??";

	constexpr uint32_t kManagerGetCallOffset = 13;
	constexpr uint32_t kTryGetKeyCallOffset = 29;
	constexpr uint32_t kManagerAddressInstruction = 41;
	constexpr uint32_t kManagerGuardInstruction = 33;

	constexpr std::array<std::uint8_t, 15> kManagerGetterEntry =
	{
		0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00
	};

	constexpr std::array<std::uint8_t, 31> kTryGetKeyEntry =
	{
		0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20, 0x57,
		0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0x49, 0x8B, 0xF8, 0xB9, 0x01, 0x00, 0x00, 0x00
	};

	struct Counts
	{
		std::size_t Keys = 0;
		std::size_t UniqueKeys = 0;
		std::size_t Verified = 0;
		std::size_t Missing = 0;
		std::size_t MissingGuids = 0;
		std::size_t Available = 0;
		std::size_t Invalid = 0;
		std::size_t Errors = 0;
		std::size_t Plain = 0;
		bool bComplete = false;
	};

	/* --------------------------------------------------------------------- */
	/* Native key provider (signature scan + TryGetKey ABI)                  */
	/* --------------------------------------------------------------------- */

	/* Leaf function: SEH without C++ unwinding. The engine's TryGetKey takes its own lock. */
	int QueryNative(const std::uintptr_t Manager, const std::uintptr_t Lookup, const Guid* Id, Key* Out) noexcept
	{
		__try
		{
			return reinterpret_cast<bool(__fastcall*)(std::uintptr_t, const Guid*, Key*)>(Lookup)(Manager, Id, Out) ? 1 : 0;
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			return -1;
		}
	}

	struct NativeProvider
	{
		std::uintptr_t Manager = 0;
		std::uintptr_t TryGetKey = 0;
		std::string Error;

		static bool Matches(const std::uintptr_t Address, const std::uint8_t* Bytes, const std::size_t Size)
		{
			if (Address == 0 || PlatformWindows::IsBadReadPtr(reinterpret_cast<const void*>(Address)))
				return false;
			return std::memcmp(reinterpret_cast<const void*>(Address), Bytes, Size) == 0;
		}

		static std::uintptr_t ResolveCall(const std::uintptr_t At)
		{
			if (At == 0 || PlatformWindows::IsBadReadPtr(reinterpret_cast<const void*>(At)))
				return 0;
			if (*reinterpret_cast<const std::uint8_t*>(At) != 0xE8)
				return 0;
			std::int32_t Relative = 0;
			std::memcpy(&Relative, reinterpret_cast<const void*>(At + 1), sizeof(Relative));
			return At + 5 + static_cast<std::intptr_t>(Relative);
		}

		static void* ScanCommitted(const uintptr_t Start, const uintptr_t End, const char* Signature)
		{
			constexpr DWORD ReadableMask = (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
			constexpr DWORD BlockedMask = (PAGE_GUARD | PAGE_NOACCESS);

			if (Start >= End)
				return nullptr;

			MEMORY_BASIC_INFORMATION Mbi = {};
			uintptr_t Address = Start;

			while (Address < End)
			{
				if (VirtualQuery(reinterpret_cast<const void*>(Address), &Mbi, sizeof(Mbi)) == 0)
					break;

				const uintptr_t RegionStart = reinterpret_cast<uintptr_t>(Mbi.BaseAddress);
				const uintptr_t RegionEnd = RegionStart + Mbi.RegionSize;
				if (RegionEnd <= Address)
					break;

				if (Mbi.State == MEM_COMMIT && (Mbi.Protect & BlockedMask) == 0 && (Mbi.Protect & ReadableMask) != 0)
				{
					const uintptr_t ScanStart = (Address > RegionStart) ? Address : RegionStart;
					const uintptr_t ScanEnd = (RegionEnd < End) ? RegionEnd : End;
					if (ScanEnd > ScanStart + 16)
					{
						if (void* Found = PlatformWindows::FindPatternInRange(Signature, ScanStart, ScanEnd - ScanStart, false, 0))
							return Found;
					}
				}

				Address = RegionEnd;
			}
			return nullptr;
		}

		static void* FindInExecutableSections(const char* Signature)
		{
			const uintptr_t Base = PlatformWindows::GetModuleBase(nullptr);
			if (Base == 0 || PlatformWindows::IsBadReadPtr(reinterpret_cast<const void*>(Base)))
				return nullptr;

			const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(Base);
			if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || Dos->e_lfanew > 0x1000)
				return nullptr;

			const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(Base + static_cast<uintptr_t>(Dos->e_lfanew));
			if (Nt->Signature != IMAGE_NT_SIGNATURE)
				return nullptr;

			const IMAGE_SECTION_HEADER* Sections = IMAGE_FIRST_SECTION(Nt);
			for (WORD i = 0; i < Nt->FileHeader.NumberOfSections; ++i)
			{
				const IMAGE_SECTION_HEADER& Section = Sections[i];
				if ((Section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
					continue;
				const uintptr_t Start = Base + Section.VirtualAddress;
				const uintptr_t End = Start + Section.Misc.VirtualSize;
				if (void* Found = ScanCommitted(Start, End, Signature))
					return Found;
			}
			return nullptr;
		}

		bool Load()
		{
			Manager = 0;
			TryGetKey = 0;
			Error.clear();

			void* Match = FindInExecutableSections(kKeyQueryPattern);
			if (Match == nullptr)
			{
				Error = "encryption key query pattern was not found";
				return false;
			}

			const uintptr_t Caller = reinterpret_cast<uintptr_t>(Match);
			const uintptr_t Getter = ResolveCall(Caller + kManagerGetCallOffset);
			const uintptr_t Lookup = ResolveCall(Caller + kTryGetKeyCallOffset);

			if (!Matches(Getter, kManagerGetterEntry.data(), kManagerGetterEntry.size()))
			{
				Error = "singleton getter prologue does not match";
				return false;
			}
			if (!Matches(Lookup, kTryGetKeyEntry.data(), kTryGetKeyEntry.size()))
			{
				Error = "key lookup prologue does not match";
				return false;
			}

			const uintptr_t LeaAt = Getter + kManagerAddressInstruction;
			const uintptr_t GuardAt = Getter + kManagerGuardInstruction;
			if (PlatformWindows::IsBadReadPtr(reinterpret_cast<const void*>(LeaAt)) ||
				PlatformWindows::IsBadReadPtr(reinterpret_cast<const void*>(GuardAt)))
			{
				Error = "singleton getter body is unreadable";
				return false;
			}

			std::array<std::uint8_t, 7> Lea{};
			std::array<std::uint8_t, 6> Guard{};
			std::memcpy(Lea.data(), reinterpret_cast<const void*>(LeaAt), Lea.size());
			std::memcpy(Guard.data(), reinterpret_cast<const void*>(GuardAt), Guard.size());
			if (Lea[0] != 0x48 || Lea[1] != 0x8D || Lea[2] != 0x05 ||
				Guard[0] != 0x39 || Guard[1] != 0x05)
			{
				Error = "singleton address/initialization instructions do not match";
				return false;
			}

			std::int32_t Displacement = 0;
			std::int32_t GuardDisplacement = 0;
			std::memcpy(&Displacement, Lea.data() + 3, sizeof(Displacement));
			std::memcpy(&GuardDisplacement, Guard.data() + 2, sizeof(GuardDisplacement));

			const uintptr_t ManagerAddress = LeaAt + Lea.size() + static_cast<std::intptr_t>(Displacement);
			const uintptr_t GuardAddress = GuardAt + Guard.size() + static_cast<std::intptr_t>(GuardDisplacement);

			std::int32_t GuardValue = 0;
			if (PlatformWindows::IsBadReadPtr(reinterpret_cast<const void*>(GuardAddress)))
			{
				Error = "singleton guard is unreadable";
				return false;
			}
			std::memcpy(&GuardValue, reinterpret_cast<const void*>(GuardAddress), sizeof(GuardValue));
			if (GuardValue >= -1)
			{
				Error = "native encryption key manager is not initialized";
				return false;
			}

			Manager = ManagerAddress;
			TryGetKey = Lookup;
			return true;
		}

		bool Query(const Guid& Id, Key& Out)
		{
			if (Manager == 0 || TryGetKey == 0)
				return false;
			const int Result = QueryNative(Manager, TryGetKey, &Id, &Out);
			if (Result < 0)
			{
				Manager = 0;
				TryGetKey = 0;
				Error = "native encryption key query faulted; collection disabled";
				return false;
			}
			return Result > 0;
		}
	};

	/* --------------------------------------------------------------------- */
	/* Discovery / collection / export                                       */
	/* --------------------------------------------------------------------- */

	std::filesystem::path ExecutablePath()
	{
		std::wstring Buffer(MAX_PATH, L'\0');
		for (;;)
		{
			const DWORD Size = GetModuleFileNameW(nullptr, Buffer.data(), static_cast<DWORD>(Buffer.size()));
			if (Size == 0)
				return {};
			if (Size < Buffer.size())
			{
				Buffer.resize(Size);
				break;
			}
			Buffer.resize(Buffer.size() * 2);
		}
		return std::filesystem::path(Buffer);
	}

	std::filesystem::path ResolveRoot()
	{
		if (!Settings::Config::AesKeysRoot.empty())
			return std::filesystem::path(Settings::Config::AesKeysRoot);

		const auto Executable = ExecutablePath();
		if (Executable.empty())
			return {};
		// <root>/SilverPalace/Binaries/Win64/SilverPalaceClient-Win64-Shipping.exe -> <root>/SilverPalace
		if (_wcsicmp(Executable.filename().c_str(), L"SilverPalaceClient-Win64-Shipping.exe") == 0)
			return Executable.parent_path().parent_path().parent_path();
		return Executable.parent_path();
	}

	std::filesystem::path ResolveOutput()
	{
		if (!Settings::Config::AesKeysOutputPath.empty())
			return std::filesystem::path(Settings::Config::AesKeysOutputPath);
		return std::filesystem::path(Settings::Generator::SDKGenerationPath) / "AesKeys";
	}

	bool Collect(
		Catalog& Scan,
		KeyMap& Keys,
		NativeProvider& Provider,
		CryptoContext& Crypto,
		const bool bCacheDecryptedIndexes,
		std::map<std::size_t, Bytes>& DecryptedIndexCache)
	{
		std::set<Guid> Requested;
		std::set<Guid> Changed;
		std::size_t CachedBytes = 0;

		for (const auto& C : Scan.Containers)
		{
			if (!C.bEncrypted || C.Status == State::Error || C.Status == State::Verified || !Requested.insert(C.Id).second)
				continue;
			Key Value{};
			if (Provider.Query(C.Id, Value))
			{
				const auto Previous = Keys.find(C.Id);
				if (Previous == Keys.end() || Previous->second != Value)
				{
					Keys[C.Id] = Value;
					Changed.insert(C.Id);
				}
			}
		}

		for (std::size_t i = 0; i < Scan.Containers.size(); ++i)
		{
			auto& C = Scan.Containers[i];
			if (C.bEncrypted && C.Status != State::Error && Changed.contains(C.Id))
			{
				C.Status = State::Missing;
				C.Error.clear();
			}
			if (!C.bEncrypted || C.Status == State::Error || C.Status == State::Verified)
				continue;
			const auto Found = Keys.find(C.Id);
			if (Found == Keys.end())
			{
				C.Status = State::Missing;
				continue;
			}
			if (C.Status == State::Available || C.Status == State::InvalidKey)
				continue;
			try
			{
				Bytes Decrypted;
				const bool bWantCache = bCacheDecryptedIndexes && (CachedBytes + C.IndexSize <= kDecryptedIndexCacheBudget);
				VerifyContainer(C, Found->second, Crypto, bWantCache ? &Decrypted : nullptr);
				if (bWantCache && C.Status == State::Verified && !Decrypted.empty())
				{
					CachedBytes += Decrypted.size();
					DecryptedIndexCache.emplace(i, std::move(Decrypted));
				}
			}
			catch (const std::exception& e)
			{
				C.Status = State::Error;
				C.Error = e.what();
			}
		}
		return !Changed.empty();
	}

	Counts Summarize(const Catalog& Scan, const KeyMap& Keys)
	{
		Counts Result;
		Result.Keys = Keys.size();
		std::set<Key> Unique;
		std::set<Guid> MissingGuids;
		for (const auto& [Id, Value] : Keys)
			Unique.insert(Value);
		Result.UniqueKeys = Unique.size();
		Result.Errors = Scan.ScanErrors.size();

		for (const auto& Item : Scan.Containers)
		{
			switch (Item.Status)
			{
			case State::Verified: ++Result.Verified; break;
			case State::Missing: ++Result.Missing; MissingGuids.insert(Item.Id); break;
			case State::Available: ++Result.Available; break;
			case State::InvalidKey: ++Result.Invalid; break;
			case State::Unencrypted: ++Result.Plain; break;
			default: ++Result.Errors; break;
			}
		}
		Result.MissingGuids = MissingGuids.size();
		Result.bComplete = !Scan.Containers.empty() && !Result.Missing && !Result.Errors && !Result.Invalid && !Result.Available;
		return Result;
	}

	std::string ReportJson(const Catalog& Scan, const KeyMap& Keys, const std::filesystem::path& Root, const std::string_view ProviderError)
	{
		const auto C = Summarize(Scan, Keys);

		std::string Out = "{\n\"schemaVersion\":1,\"game\":\"sp\",\"pid\":" + std::to_string(GetCurrentProcessId()) +
			",\"capturedAtUtc\":" + QuoteJson(UtcTimestampNow()) + ",\"keySource\":\"engine_registry_and_previous_export\",\"root\":" + QuoteJson(PathText(Root)) +
			",\"providerError\":" + QuoteJson(ProviderError) + ",\"complete\":" + (C.bComplete ? "true" : "false") +
			",\"keyGuidCount\":" + std::to_string(C.Keys) + ",\"uniqueKeyCount\":" + std::to_string(C.UniqueKeys) +
			",\"verifiedPackages\":" + std::to_string(C.Verified) + ",\"missingKeyPackages\":" + std::to_string(C.Missing) +
			",\"missingKeyGuidCount\":" + std::to_string(C.MissingGuids) +
			",\"unverifiedPackages\":" + std::to_string(C.Available) + ",\"invalidKeyPackages\":" + std::to_string(C.Invalid) +
			",\"errorCount\":" + std::to_string(C.Errors) + ",\"scanErrors\":[";
		bool bFirst = true;
		for (const auto& Error : Scan.ScanErrors)
		{
			if (!bFirst) Out += ',';
			bFirst = false;
			Out += QuoteJson(Error);
		}
		Out += "],\"packages\":[\n";
		bFirst = true;
		for (const auto& P : Scan.Containers)
		{
			if (!bFirst) Out += ",\n";
			bFirst = false;
			Out += "{\"path\":" + QuoteJson(PathText(P.Path.lexically_relative(Root))) +
				",\"status\":" + QuoteJson(StateId(P.Status)) + ",\"encrypted\":" + (P.bEncrypted ? "true" : "false") +
				",\"guid\":" + QuoteJson(P.bEncrypted ? GuidText(P.Id) : "") + ",\"error\":" + QuoteJson(P.Error) + '}';
		}
		return Out + "\n]}\n";
	}

	std::string MissingCsv(const Catalog& Scan)
	{
		std::string Out = "path,guid,status,detail\r\n";
		for (const auto& P : Scan.Containers)
		{
			if (P.Status == State::Missing)
				Out += CsvCell(PathText(P.Path)) + ',' + CsvCell(GuidText(P.Id)) + ",missing_key,\"\"\r\n";
		}
		return Out;
	}

	std::string BuildListingFingerprint(
		const Catalog& Scan,
		const KeyMap& Keys,
		const std::filesystem::path& Root,
		const bool bIncludeUnencrypted)
	{
		std::string Out = PathText(Root) + (bIncludeUnencrypted ? "|1|" : "|0|");
		for (const auto& C : Scan.Containers)
		{
			Out += PathText(C.Path);
			Out += '|';
			Out += std::to_string(C.FileSize);
			Out += '|';
			Out += StateId(C.Status);
			if (C.bEncrypted)
			{
				const auto It = Keys.find(C.Id);
				if (It != Keys.end())
				{
					Out += '|';
					Out += KeyText(It->second);
				}
			}
			Out += '\n';
		}
		return Out;
	}

	std::string LastListingFingerprint;
}

namespace AesKeys
{
	void CollectAndExport()
	{
		try
		{
			const auto Root = ResolveRoot();
			const auto Output = ResolveOutput();
			if (Root.empty())
			{
				std::cerr << "\n[AesKeys] client executable path is unavailable; skipped.\n" << std::endl;
				return;
			}

			CryptoContext Crypto;
			auto CatalogData = DiscoverContainers(Root);
			const auto SavedKeys = ReadSavedKeys(Output / "aes-keys.json");
			KeyMap Keys = SavedKeys;
			NativeProvider Provider;
			const bool bProviderReady = Provider.Load();

			std::cerr << std::dec << "\n[AesKeys] root: " << PathText(Root) << "\n";
			if (bProviderReady)
			{
				std::cerr << "[AesKeys] provider: ready (manager=0x" << std::hex << Provider.Manager
				          << ", try-get-key=0x" << Provider.TryGetKey << ")" << std::dec << "\n";
			}
			else
			{
				std::cerr << "[AesKeys] provider unavailable: " << Provider.Error << "\n";
			}

			std::map<std::size_t, Bytes> DecryptedIndexCache;
			Collect(CatalogData, Keys, Provider, Crypto, Settings::Config::bAesKeysExportListing, DecryptedIndexCache);

			const auto KeysText = FormatKeysJson(Keys);
			const auto MissingText = MissingCsv(CatalogData);
			const auto ReportText = ReportJson(CatalogData, Keys, Root, Provider.Error);

			const bool bExported = WriteTextFileAtomic(Output / "aes-keys.json", KeysText) &&
				WriteTextFileAtomic(Output / "missing-keys.csv", MissingText) &&
				WriteTextFileAtomic(Output / "aes-report.json", ReportText);

			bool bListingExported = true;
			bool bListingSkipped = false;
			ListingExportStats ListingStats{};
			const auto ListingPath = Output / "container-listing.json";

			if (Settings::Config::bAesKeysExportListing)
			{
				const std::string Fingerprint = BuildListingFingerprint(
					CatalogData, Keys, Root, Settings::Config::bAesKeysIncludeUnencrypted);
				std::error_code Ec;
				const bool bExists = std::filesystem::exists(ListingPath, Ec) && !Ec;
				if (bExists && Fingerprint == LastListingFingerprint)
				{
					bListingSkipped = true;
				}
				else
				{
					Bytes CurrentIndex;
					bListingExported = StreamContainerListingJson(
						ListingPath,
						Root,
						CatalogData,
						Keys,
						Crypto,
						Settings::Config::bAesKeysIncludeUnencrypted,
						[&DecryptedIndexCache, &CurrentIndex](const std::size_t Idx) -> std::span<const std::uint8_t>
						{
							CurrentIndex.clear();
							const auto It = DecryptedIndexCache.find(Idx);
							if (It != DecryptedIndexCache.end())
							{
								CurrentIndex = std::move(It->second);
								DecryptedIndexCache.erase(It);
							}
							return CurrentIndex;
						},
						&ListingStats);
					if (bListingExported)
						LastListingFingerprint = Fingerprint;
				}
			}
			DecryptedIndexCache.clear();

			const auto C = Summarize(CatalogData, Keys);
			std::cerr << std::dec << "[AesKeys] packages: " << CatalogData.Containers.size()
			          << " | key GUIDs: " << C.Keys << " | distinct keys: " << C.UniqueKeys << "\n"
			          << "[AesKeys] verified: " << C.Verified << " | missing key: " << C.Missing
			          << " | unencrypted: " << C.Plain << " | invalid key: " << C.Invalid
			          << " | unverified: " << C.Available << " | errors: " << C.Errors << "\n";
			if (bExported)
			{
				std::cerr << "[AesKeys] exported: " << PathText(Output) << "\\aes-keys.json | aes-report.json | missing-keys.csv\n";
			}
			else
			{
				std::cerr << "[AesKeys] export failed: " << PathText(Output) << "\n";
			}
			if (Settings::Config::bAesKeysExportListing)
			{
				if (bListingSkipped)
				{
					std::cerr << "[AesKeys] container-listing.json unchanged; skipped rewrite.\n";
				}
				else if (bListingExported)
				{
					std::cerr << "[AesKeys] listing: " << PathText(ListingPath)
					          << " (containers=" << ListingStats.ContainersWritten
					          << ", entries=" << ListingStats.TotalEntries
					          << ", parseErrors=" << ListingStats.ParseErrors << ")\n";
				}
				else
				{
					std::cerr << "[AesKeys] listing export failed: " << PathText(ListingPath) << "\n";
				}
			}
			std::cerr << std::endl;
		}
		catch (const std::exception& e)
		{
			std::cerr << "\n[AesKeys] collection failed: " << e.what() << "\n" << std::endl;
		}
		catch (...)
		{
			std::cerr << "\n[AesKeys] collection failed with an unknown error.\n" << std::endl;
		}
	}
}
