#include <fltKernel.h>
#include "protocol.h"

#define HF_TAG 'cSfH'
#define HF_WAIT_MS 75
#define HF_NAME_OPTIONS (FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT)

DRIVER_INITIALIZE DriverEntry;

typedef struct _HF_CLIENT {
    EX_RUNDOWN_REF Rundown;
    PFLT_PORT Port;
    PEPROCESS Process;
} HF_CLIENT;

static PFLT_FILTER Filter;
static PFLT_PORT Server;
static KSPIN_LOCK ClientLock;
static HF_CLIENT *Client;

static NTSTATUS FLTAPI
Connect(_In_ PFLT_PORT Port, _In_opt_ PVOID Cookie,
        _In_reads_bytes_opt_(Size) PVOID Context, _In_ ULONG Size,
        _Outptr_result_maybenull_ PVOID *Connection)
{
    KIRQL irql;
    HF_CLIENT *client;
    UNREFERENCED_PARAMETER(Cookie);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Size);
    *Connection = NULL;

    client = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*client), HF_TAG);
    if (client == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    ExInitializeRundownProtection(&client->Rundown);
    client->Port = Port;
    client->Process = PsGetCurrentProcess();
    ObReferenceObject(client->Process);

    KeAcquireSpinLock(&ClientLock, &irql);
    if (Client != NULL) {
        KeReleaseSpinLock(&ClientLock, irql);
        ObDereferenceObject(client->Process);
        ExFreePoolWithTag(client, HF_TAG);
        return STATUS_DEVICE_BUSY;
    }
    Client = client;
    *Connection = client;
    KeReleaseSpinLock(&ClientLock, irql);
    return STATUS_SUCCESS;
}

static VOID FLTAPI
Disconnect(_In_opt_ PVOID Connection)
{
    KIRQL irql;
    HF_CLIENT *client = Connection;
    if (client == NULL) return;

    KeAcquireSpinLock(&ClientLock, &irql);
    Client = NULL;
    KeReleaseSpinLock(&ClientLock, irql);

    /* No new sends can start. No driver lock is held across a wait. */
    ExWaitForRundownProtectionRelease(&client->Rundown);
    FltCloseClientPort(Filter, &client->Port);
    ObDereferenceObject(client->Process);
    ExFreePoolWithTag(client, HF_TAG);
}

static HF_CLIENT *
AcquireClient(_In_ PFLT_CALLBACK_DATA Data)
{
    KIRQL irql;
    HF_CLIENT *client;
    PEPROCESS requestor = FltGetRequestorProcess(Data);
    if (requestor == NULL) return NULL;

    KeAcquireSpinLock(&ClientLock, &irql);
    client = Client;
    if (client != NULL && (client->Process == requestor ||
                            !ExAcquireRundownProtection(&client->Rundown))) {
        client = NULL;
    }
    KeReleaseSpinLock(&ClientLock, irql);
    return client;
}

static BOOLEAN
IsScript(_In_ PCUNICODE_STRING Extension)
{
    static const UNICODE_STRING scripts[] = {
        RTL_CONSTANT_STRING(L"ps1"), RTL_CONSTANT_STRING(L"psm1"),
        RTL_CONSTANT_STRING(L"bat"), RTL_CONSTANT_STRING(L"cmd"),
        RTL_CONSTANT_STRING(L"vbs"), RTL_CONSTANT_STRING(L"js"),
        RTL_CONSTANT_STRING(L"jse"), RTL_CONSTANT_STRING(L"wsf"),
        RTL_CONSTANT_STRING(L"hta")
    };
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(scripts); ++i) {
        if (RtlEqualUnicodeString(Extension, &scripts[i], TRUE)) return TRUE;
    }
    return FALSE;
}

static BOOLEAN
IsImage(_In_ PCUNICODE_STRING Extension)
{
    static const UNICODE_STRING images[] = {
        RTL_CONSTANT_STRING(L"exe"), RTL_CONSTANT_STRING(L"dll"),
        RTL_CONSTANT_STRING(L"com"), RTL_CONSTANT_STRING(L"scr"),
        RTL_CONSTANT_STRING(L"sys"), RTL_CONSTANT_STRING(L"msi")
    };
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(images); ++i) {
        if (RtlEqualUnicodeString(Extension, &images[i], TRUE)) return TRUE;
    }
    return FALSE;
}

static BOOLEAN
ShouldBlock(_In_ PFLT_CALLBACK_DATA Data, _In_ PCUNICODE_STRING Name,
            _In_ ULONG Flags)
{
    HF_CLIENT *client;
    HOLDFAST_SCAN_REQUEST *request;
    HOLDFAST_SCAN_REPLY reply = {0};
    ULONG length = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;

    if (Name->Length == 0 || Name->Length % sizeof(WCHAR) != 0 ||
        Name->Length >= sizeof(request->Path)) return FALSE;

    client = AcquireClient(Data);
    if (client == NULL) return FALSE;

    /* ExAllocatePool2 zeroes the unused path and terminator. */
    request = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*request), HF_TAG);
    if (request == NULL) {
        ExReleaseRundownProtection(&client->Rundown);
        return FALSE;
    }
    request->Version = HOLDFAST_PROTOCOL_VERSION;
    request->ProcessId = FltGetRequestorProcessId(Data);
    request->Flags = Flags;
    request->PathUnits = Name->Length / sizeof(WCHAR);
    RtlCopyMemory(request->Path, Name->Buffer, Name->Length);

    timeout.QuadPart = -10000LL * HF_WAIT_MS;
    status = FltSendMessage(Filter, &client->Port, request, sizeof(*request),
                            &reply, &length, &timeout);
    ExReleaseRundownProtection(&client->Rundown);
    ExFreePoolWithTag(request, HF_TAG);

    /* STATUS_TIMEOUT passes NT_SUCCESS. Only a complete block reply denies I/O. */
    return status == STATUS_SUCCESS && length == sizeof(reply) &&
           reply.Version == HOLDFAST_PROTOCOL_VERSION && reply.Verdict == HOLDFAST_BLOCK;
}

static BOOLEAN
CanAsk(_In_ PFLT_CALLBACK_DATA Data)
{
    KIRQL irql;
    BOOLEAN connected;
    if (Data->RequestorMode != UserMode || !FLT_IS_IRP_OPERATION(Data) ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
        KeGetCurrentIrql() != PASSIVE_LEVEL || IoGetTopLevelIrp() != NULL ||
        KeAreAllApcsDisabled()) return FALSE;

    KeAcquireSpinLock(&ClientLock, &irql);
    connected = Client != NULL;
    KeReleaseSpinLock(&ClientLock, irql);
    return connected;
}

static FLT_PREOP_CALLBACK_STATUS
Decide(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PFLT_FILE_NAME_INFORMATION Name,
       _In_ ULONG Flags, _In_ BOOLEAN Read)
{
    BOOLEAN block = FALSE;
    if (NT_SUCCESS(FltParseFileNameInformation(Name))) {
        BOOLEAN script = IsScript(&Name->Extension);
        if (Read && script) Flags |= HOLDFAST_SCRIPT_READ;
        if (!script && !IsImage(&Name->Extension)) {
            Flags &= HOLDFAST_EXECUTE;
        }
        if (Flags != 0) block = ShouldBlock(Data, &Name->Name, Flags);
    }
    FltReleaseFileNameInformation(Name);
    if (!block) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI
PreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS Objects,
          _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION name;
    ACCESS_MASK access;
    ULONG options, flags = 0;
    BOOLEAN read;
    UNREFERENCED_PARAMETER(Objects);
    *CompletionContext = NULL;

    if (!CanAsk(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    options = Data->Iopb->Parameters.Create.Options;
    if (FlagOn(options, FILE_DIRECTORY_FILE | FILE_OPEN_BY_FILE_ID | FILE_OPEN_REPARSE_POINT) ||
        FlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY | SL_OPEN_PAGING_FILE)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (FlagOn(access, FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL) ||
        (options >> 24) != FILE_OPEN) flags |= HOLDFAST_WRITE;
    if (FlagOn(access, FILE_EXECUTE | GENERIC_EXECUTE | GENERIC_ALL)) flags |= HOLDFAST_EXECUTE;
    read = BooleanFlagOn(access, FILE_READ_DATA | GENERIC_READ | GENERIC_ALL);
    if (flags == 0 && !read) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (!NT_SUCCESS(FltGetFileNameInformation(Data, HF_NAME_OPTIONS, &name))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return Decide(Data, name, flags, read);
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI
PreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS Objects,
                  _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION name;
    PFILE_RENAME_INFORMATION rename;
    FILE_INFORMATION_CLASS kind;
    ULONG length;
    const ULONG offset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    *CompletionContext = NULL;

    kind = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if ((kind != FileRenameInformation && kind != FileRenameInformationEx) ||
        !CanAsk(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    length = Data->Iopb->Parameters.SetFileInformation.Length;
    rename = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    if (rename == NULL || length < offset || rename->FileNameLength == 0 ||
        rename->FileNameLength > length - offset || rename->FileNameLength > MAXUSHORT ||
        rename->FileNameLength % sizeof(WCHAR) != 0) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (!NT_SUCCESS(FltGetDestinationFileNameInformation(
            Objects->Instance, Objects->FileObject, rename->RootDirectory, rename->FileName,
            rename->FileNameLength, HF_NAME_OPTIONS, &name))) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    return Decide(Data, name, HOLDFAST_WRITE | HOLDFAST_RENAME, FALSE);
}

static NTSTATUS FLTAPI
InstanceSetup(_In_ PCFLT_RELATED_OBJECTS Objects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
              _In_ DEVICE_TYPE Type, _In_ FLT_FILESYSTEM_TYPE FileSystem)
{
    UNREFERENCED_PARAMETER(Objects);
    UNREFERENCED_PARAMETER(Flags);
    return Type == FILE_DEVICE_DISK_FILE_SYSTEM && FileSystem == FLT_FSTYPE_NTFS
        ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

static VOID
ShutdownFilter(VOID)
{
    if (Server != NULL) FltCloseCommunicationPort(Server);
    /* FltMgr disconnects remaining clients during unregister. */
    FltUnregisterFilter(Filter);
}

static NTSTATUS FLTAPI
Unload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    ShutdownFilter();
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION Operations[] = {
    { IRP_MJ_CREATE, 0, PreCreate, NULL, NULL },
    { IRP_MJ_SET_INFORMATION, 0, PreSetInformation, NULL, NULL },
    { IRP_MJ_OPERATION_END, 0, NULL, NULL, NULL }
};

static const FLT_REGISTRATION Registration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0, NULL,
    Operations, Unload, InstanceSetup, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

_Use_decl_annotations_
NTSTATUS
DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(HOLDFAST_PORT_NAME);
    OBJECT_ATTRIBUTES attributes;
    PSECURITY_DESCRIPTOR security;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeSpinLock(&ClientLock);
    status = FltRegisterFilter(DriverObject, &Registration, &Filter);
    if (!NT_SUCCESS(status)) return status;

    status = FltBuildDefaultSecurityDescriptor(&security, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                                   NULL, security);
        status = FltCreateCommunicationPort(Filter, &Server, &attributes, NULL,
                                            Connect, Disconnect, NULL, 1);
        FltFreeSecurityDescriptor(security);
        if (NT_SUCCESS(status)) status = FltStartFiltering(Filter);
    }
    if (!NT_SUCCESS(status)) ShutdownFilter();
    return status;
}
