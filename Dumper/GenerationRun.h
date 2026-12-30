#pragma once
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <process.h>
#include <share.h>
#include <utility>

namespace GenerationRun
{
namespace fs = std::filesystem;
struct Failure : std::runtime_error
{
    using runtime_error::runtime_error;
};
inline fs::path Log, Marker, FailedFile;
inline FILE *LogFile = nullptr;
inline std::streambuf *ConsoleBuffer = nullptr;
inline std::string Id, Stage = "start", Last = "none";
inline bool Backup = false, Lost = false, Warned = false;
inline size_t Written = 0, Skipped = 0;

inline std::string Field(const fs::path &Path)
{
    auto Bytes = Path.u8string();
    return std::string(Bytes.begin(), Bytes.end());
}

inline int CloseLogFile() noexcept
{
    if (LogFile && fclose(std::exchange(LogFile, nullptr)))
        return errno ? errno : EIO;
    return 0;
}

inline void SelectLog(const fs::path &Folder)
{
    for (unsigned i = 0;; ++i)
    {
        Log = Folder / (Id + (i ? "-" + std::to_string(i) : "") + ".log");
        if (!i)
            fs::create_directories(Folder);
        LogFile = _wfsopen(Log.c_str(), L"wbx", _SH_DENYWR);
        if (LogFile)
            return;
        if (errno != EEXIST)
            throw std::system_error(errno, std::generic_category());
    }
}

inline void Fallback(int Code)
{
    CloseLogFile();
    // Never send a failed log write back through the tee.
    std::ostream Console(ConsoleBuffer ? ConsoleBuffer : std::cerr.rdbuf());
    Console << "Log unavailable " << Field(Log) << " error=" << Code << std::endl;
    if (!Backup)
    {
        Backup = Warned = true;
        try
        {
            SelectLog(fs::temp_directory_path() / "Dumper-7-Logs");
            Console << "Fallback log " << Field(Log) << std::endl;
            return;
        }
        catch (const std::system_error &e)
        {
            Console << Field(Log) << " error=" << e.code() << std::endl;
        }
    }
    Lost = true;
    throw Failure("log_unavailable");
}

// A false result means we switched logs. Rebuild the record with the fallback status.
inline bool WriteRecord(const std::string &Fields, bool Final = false)
{
    if (!LogFile || Lost)
        throw Failure("log_unavailable");
    auto Line = "run=" + Id + " stage=" + Stage + (Backup ? " log=fallback " : " ") + Fields;
    for (char &c : Line)
        if (c == '\r' || c == '\n')
            c = ' ';
    Line += '\n';
    int Error = 0;
    if (fwrite(Line.data(), 1, Line.size(), LogFile) != Line.size() || fflush(LogFile))
        Error = errno ? errno : EIO;
    else if (Final)
        Error = CloseLogFile();
    if (!Error)
        return true;
    Fallback(Error);
    return false;
}

class DiagnosticTee : public std::streambuf
{
    std::string Pending;

    std::streamsize xsputn(const char *Data, std::streamsize Count) override
    {
        const auto Sent = ConsoleBuffer->sputn(Data, Count);
        if (!Lost && !ConsoleOnly)
        {
            for (std::streamsize i = 0; i < Count; ++i)
            {
                if (Data[i] == '\n')
                    FlushLine();
                else
                    Pending += Data[i];
            }
        }
        return Sent;
    }

    int_type overflow(int_type Value) override
    {
        if (traits_type::eq_int_type(Value, traits_type::eof()))
            return traits_type::not_eof(Value);
        const char Byte = traits_type::to_char_type(Value);
        return xsputn(&Byte, 1) == 1 ? Value : traits_type::eof();
    }

    // cerr is unit-buffered: flush the console on each insertion, the log once per line.
    int sync() override { return ConsoleBuffer->pubsync(); }

  public:
    bool ConsoleOnly = false;

    void FlushLine() noexcept
    {
        if (Pending.empty())
            return;
        try
        {
            while (!WriteRecord("diagnostic=" + Pending)) {}
        }
        catch (...)
        {
            // Do not poison cerr or throw from a streambuf during unwinding.
            Lost = true;
        }
        Pending.clear();
    }

    void Detach()
    {
        if (ConsoleBuffer)
        {
            std::cerr.rdbuf(ConsoleBuffer);
            ConsoleBuffer = nullptr;
            FlushLine();
        }
        ConsoleOnly = false;
    }
};
inline DiagnosticTee Diagnostics;

inline void Event(const std::string &Fields)
{
    Diagnostics.FlushLine();
    while (!WriteRecord(Fields)) {}
}

inline void Start(const fs::path &Root, const fs::path &Fixed)
{
    Diagnostics.Detach();
    if (CloseLogFile())
        throw Failure("log_unavailable");
    Backup = Lost = Warned = false;
    Stage = "start";
    Last = "none";
    FailedFile.clear();
    Marker.clear();
    Written = Skipped = 0;
    using namespace std::chrono;
    Id = std::format("{:%Y%m%d-%H%M%S}-{}-{}", floor<seconds>(system_clock::now()), _getpid(),
                     steady_clock::now().time_since_epoch().count());
    try
    {
        if (Fixed.empty())
            SelectLog(Root / "Logs");
        else
        {
            Log = Fixed;
            if (Fixed.has_parent_path())
                fs::create_directories(Fixed.parent_path());
            LogFile = _wfsopen(Log.c_str(), L"ab", _SH_DENYNO);
            if (!LogFile)
                throw std::system_error(errno, std::generic_category());
        }
    }
    catch (const std::system_error &e)
    {
        Fallback(e.code().value());
    }
    Event("status=running");
    ConsoleBuffer = std::cerr.rdbuf(&Diagnostics);
}

inline void Check()
{
    if (Lost)
        throw Failure("log_unavailable");
    if (!FailedFile.empty())
        throw Failure("output_io file=" + Field(FailedFile));
}

inline void Enter(std::string Next)
{
    Diagnostics.FlushLine();
    Check();
    Last = Stage;
    Stage = std::move(Next);
    Event("event=begin");
}

class Output : public std::ofstream
{
    fs::path Path;
    const int EntryUncaught = std::uncaught_exceptions();

  public:
    Output() = default;
    explicit Output(const fs::path &File, openmode Mode = out)
    {
        open(File, Mode);
    }
    void open(const fs::path &File, openmode Mode = out)
    {
        Check();
        Path = File;
        std::ofstream::open(File, Mode);
        if (!*this)
            throw Failure("open_failed file=" + Field(File));
    }
    void close()
    {
        flush();
        std::ofstream::close();
        if (!*this)
            throw Failure("output_io file=" + Field(Path));
        ++Written;
    }
    ~Output() noexcept
    {
        // The base filebuf still closes on unwind, but a partial output is not a success.
        if (!is_open() || std::uncaught_exceptions() > EntryUncaught)
            return;
        try
        {
            close();
        }
        catch (...)
        {
            if (FailedFile.empty())
                FailedFile.swap(Path);
        }
    }
};

inline void BeginOutput(const fs::path &Folder)
{
    Marker = Folder / "INCOMPLETE";
    std::ofstream Flag(Marker);
    Flag << Id << std::endl;
    Flag.close();
    if (!Flag)
        throw Failure("marker_create file=" + Field(Marker));
}

inline void Complete()
{
    Diagnostics.FlushLine();
    Check();
    if (Marker.empty() || !fs::remove(Marker))
        throw Failure("marker_remove");
    Last = Stage;
}
} // namespace GenerationRun
