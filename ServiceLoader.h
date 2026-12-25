#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <random>
#include <vector>

namespace SvcLoader {

inline std::wstring RandName(int len = 8) {
    static const wchar_t cs[] = L"abcdefghijklmnopqrstuvwxyz0123456789";
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<size_t> dist(0, wcslen(cs) - 1);
    std::wstring out;
    for (int i = 0; i < len; i++) out += cs[dist(gen)];
    return out;
}

class DriverService {
    std::wstring m_svcName;
    std::wstring m_path;
    SC_HANDLE    m_hSCM  = nullptr;
    SC_HANDLE    m_hSvc  = nullptr;
    bool         m_up    = false;

    DriverService(const DriverService&) = delete;
    DriverService& operator=(const DriverService&) = delete;

public:
    DriverService() = default;

    bool Load(const uint8_t* blob, size_t len, const wchar_t* svcName = nullptr)
    {
        m_svcName = svcName ? svcName : RandName(10);

        wchar_t tmp[MAX_PATH]{};
        if (!GetTempPathW(MAX_PATH, tmp) || tmp[0] == L'\0') {
            wcscpy_s(tmp, L"C:\\Windows\\Temp\\");
        }
        m_path = std::wstring(tmp) + RandName(12) + L".sys";

        HANDLE hf = CreateFileW(m_path.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) return false;

        DWORD written = 0;
        BOOL wOk = WriteFile(hf, blob, static_cast<DWORD>(len), &written, nullptr);
        CloseHandle(hf);
        if (!wOk || written != len) {
            DeleteFileW(m_path.c_str());
            m_path.clear();
            return false;
        }

        m_hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
        if (!m_hSCM) {
            DeleteFileW(m_path.c_str());
            m_path.clear();
            return false;
        }

        m_hSvc = CreateServiceW(
            m_hSCM, m_svcName.c_str(), m_svcName.c_str(),
            SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
            m_path.c_str(),
            nullptr, nullptr, nullptr, nullptr, nullptr);

        if (!m_hSvc) {
            m_hSvc = OpenServiceW(m_hSCM, m_svcName.c_str(), SERVICE_ALL_ACCESS);
            if (!m_hSvc) {
                CloseServiceHandle(m_hSCM); m_hSCM = nullptr;
                DeleteFileW(m_path.c_str()); m_path.clear();
                return false;
            }
        }

        if (!StartServiceW(m_hSvc, 0, nullptr)) {
            DWORD err = GetLastError();
            if (err != ERROR_SERVICE_ALREADY_RUNNING) {
                // cleanup: delete service, close handles, remove file
                DeleteService(m_hSvc);
                CloseServiceHandle(m_hSvc); m_hSvc = nullptr;
                CloseServiceHandle(m_hSCM); m_hSCM = nullptr;
                DeleteFileW(m_path.c_str()); m_path.clear();
                return false;
            }
        }

        m_up = true;
        return true;
    }

    void Unload() {
        if (m_hSvc) {
            SERVICE_STATUS ss{};
            if (!ControlService(m_hSvc, SERVICE_CONTROL_STOP, &ss)) {
                // may fail if already stopped
            }
            if (!DeleteService(m_hSvc)) {
                // marked for deletion on reboot if handles still open
            }
            CloseServiceHandle(m_hSvc);
            m_hSvc = nullptr;
        }
        if (m_hSCM) {
            CloseServiceHandle(m_hSCM);
            m_hSCM = nullptr;
        }
        if (!m_path.empty()) {
            // overwrite before delete
            HANDLE hf = CreateFileW(m_path.c_str(), GENERIC_WRITE, 0,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD fsz = GetFileSize(hf, nullptr);
                if (fsz && fsz != INVALID_FILE_SIZE) {
                    std::vector<uint8_t> junk(fsz);
                    std::random_device rd;
                    std::mt19937 gen(rd());
                    std::uniform_int_distribution<int> dist(0, 255);
                    for (auto& b : junk) b = static_cast<uint8_t>(dist(gen));
                    DWORD w = 0;
                    SetFilePointer(hf, 0, nullptr, FILE_BEGIN);
                    WriteFile(hf, junk.data(), fsz, &w, nullptr);
                    FlushFileBuffers(hf);
                }
                CloseHandle(hf);
            }
            DeleteFileW(m_path.c_str());
            m_path.clear();
        }
        m_up = false;
    }

    ~DriverService() { Unload(); }
    bool IsLoaded() const { return m_up; }
    const std::wstring& GetPath() const { return m_path; }
};

} // namespace SvcLoader
