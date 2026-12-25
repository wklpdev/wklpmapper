#include <ntddk.h>

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING evtName = RTL_CONSTANT_STRING(L"\\BaseNamedObjects\\wklpPocAlive");
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &evtName, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE hEvent = NULL;
    NTSTATUS st = ZwCreateEvent(&hEvent, EVENT_ALL_ACCESS, &oa, NotificationEvent, TRUE);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[wklpPoc] entry=%p drv=%p evt=0x%08X\n", DriverEntry, DriverObject, st);

    return STATUS_SUCCESS;
}
