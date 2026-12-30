#pragma once

#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

// A document owns one file. A failed load always leaves an empty document.
class Utf8Ini
{
    using View = std::string_view;
    using Key = std::pair<std::string, std::string>;
    std::map<Key, std::string> values;

    static View Trim(View s)
    {
        const auto first = s.find_first_not_of(" \t");
        if (first == View::npos) return {};
        return s.substr(first, s.find_last_not_of(" \t") - first + 1);
    }

    static std::string Fold(View s)
    {
        std::string result(Trim(s));
        for (char& c : result)
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        return result;
    }

    static bool ValidUtf8(View s)
    {
        while (!s.empty())
        {
            const unsigned char lead = s.front();
            s.remove_prefix(1);
            if (!lead) return false;
            if (lead < 0x80) continue;
            if (lead < 0xc2 || lead > 0xf4) return false;
            const unsigned count = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
            if (s.size() < count) return false;
            const unsigned char next = s.front();
            if ((lead == 0xe0 && next < 0xa0) || (lead == 0xed && next >= 0xa0) ||
                (lead == 0xf0 && next < 0x90) || (lead == 0xf4 && next >= 0x90)) return false;
            for (unsigned i = 0; i < count; ++i)
                if ((s[i] & 0xc0) != 0x80) return false;
            s.remove_prefix(count);
        }
        return true;
    }

public:
    bool Load(const std::filesystem::path& path)
    {
        values.clear();
        std::ifstream in(path, std::ios::binary);
        if (!in) return false;
        constexpr size_t limit = 1024 * 1024;
        std::string bytes(limit + 1, '\0');
        in.read(bytes.data(), bytes.size());
        if (in.bad() || !in.eof() || in.gcount() > limit) return false;
        bytes.resize(in.gcount());
        View data(bytes);
        if (!ValidUtf8(data)) return false;
        if (data.starts_with("\xef\xbb\xbf")) data.remove_prefix(3);

        decltype(values) parsed;
        std::string section;
        while (!data.empty())
        {
            auto end = data.find('\n');
            View line = data.substr(0, end);
            data.remove_prefix(end == View::npos ? data.size() : end + 1);
            if (end != View::npos && line.ends_with('\r')) line.remove_suffix(1);
            if (line.find('\r') != View::npos) return false;
            line = Trim(line);
            if (line.empty() || line.front() == ';' || line.front() == '#') continue;
            if (line.front() == '[')
            {
                if (!line.ends_with(']')) return false;
                section = Fold(line.substr(1, line.size() - 2));
                if (section.empty() || section.find_first_of("[]") != std::string::npos) return false;
                continue;
            }
            auto eq = line.find('=');
            if (eq == View::npos || section.empty()) return false;
            auto key = Fold(line.substr(0, eq));
            if (key.empty()) return false;
            // Never resolve ambiguous duplicate switches by picking a winner.
            if (!parsed.emplace(Key{section, key}, Trim(line.substr(eq + 1))).second) return false;
        }
        values.swap(parsed);
        return true;
    }

    const std::string* Find(View section, View key) const
    {
        auto it = values.find({Fold(section), Fold(key)});
        return it == values.end() ? nullptr : &it->second;
    }

    bool OptIn(View section, View key) const
    {
        const auto* value = Find(section, key);
        return value && *value == "1";
    }

    static std::filesystem::path ToPath(View utf8)
    {
        return std::filesystem::path(
            std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
    }

    static std::string FromPath(const std::filesystem::path& path)
    {
        const auto bytes = path.u8string();
        return std::string(bytes.begin(), bytes.end());
    }

    static std::optional<std::int32_t> Integer(View s)
    {
        s = Trim(s);
        const bool negative = s.starts_with('-');
        if (negative || s.starts_with('+')) s.remove_prefix(1);
        const bool hex = s.starts_with("0x") || s.starts_with("0X");
        if (hex) s.remove_prefix(2);
        if (s.empty()) return {};
        std::uint32_t magnitude = 0;
        auto [ptr, error] = std::from_chars(s.data(), s.data() + s.size(), magnitude, hex ? 16 : 10);
        if (error != std::errc{} || ptr != s.data() + s.size() || magnitude > 0x7fffffffU + negative)
            return {};
        return static_cast<std::int32_t>(negative ? -std::int64_t(magnitude) : magnitude);
    }
};
