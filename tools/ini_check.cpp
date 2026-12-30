#include "../Dumper/Utf8Ini.h"
#include <iostream>
#include <Windows.h>

int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    if (argc != 3 || std::wstring_view(argv[1]) != L"--check")
    {
        std::cerr << "用法  IniCheck.exe --check <INI 文件路径>\n";
        return 2;
    }
    Utf8Ini ini;
    if (!ini.Load(argv[2]))
    {
        std::cerr << "读取失败，请检查文件、UTF-8 编码、格式和重复键。\n";
        return 2;
    }
    bool valid = true;
    for (auto key : {"SDKGenerationPath", "LogFilePath"})
    {
        const auto* value = ini.Find("Settings", key);
        if (value && value->size() >= 1023)
        {
            std::cerr << "truncated_path [Settings] " << key << '\n';
            valid = false;
        }
    }
    for (auto key : {"SleepTimeout", "DumpKey", "ShouldAutoUnload", "ExecuteSDKTestScript"})
    {
        const auto* value = ini.Find("Settings", key);
        if (value && !Utf8Ini::Integer(*value))
        {
            std::cerr << "整数无效 [Settings] " << key << '\n';
            valid = false;
        }
    }
    for (auto key : {"Enabled", "ExportListing", "IncludeUnencrypted"})
        if (ini.OptIn("AesKeys", key))
        {
            std::cerr << "敏感开关未关闭，未通过安全默认值检查。\n";
            valid = false;
            break;
        }
    if (valid) std::cout << "INI 格式、基础设置与敏感开关检查通过。\n";
    return valid ? 0 : 2;
}
