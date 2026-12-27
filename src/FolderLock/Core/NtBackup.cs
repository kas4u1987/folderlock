using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace FolderLock.Core;

/// <summary>
/// Backup-semantics reads: the mechanism that lets `serve` browse and stream
/// locked items WITHOUT touching their deny ACEs.
///
/// When the process holds SeBackupPrivilege (present — though disabled — in any
/// admin token, elevated or not), opening a file or directory with
/// FILE_FLAG_BACKUP_SEMANTICS makes NTFS bypass the DACL for the read: deny
/// ACEs (including Everyone) do not apply, and path traversal through denied
/// parents works too. The item stays fully locked on disk the whole time.
///
/// Directory contents are enumerated the raw way: ReadFile against a directory
/// handle returns FILE_DIRECTORY_INFORMATION records chained by NextEntryOffset.
/// Per-child attributes/size/timestamps come from GetFileInformationByHandle on
/// a backup handle for that child.
/// </summary>
public static class NtBackup
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint FILE_SHARE_DELETE = 0x00000004;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
    private const int ERROR_HANDLE_EOF = 233;
    private const int ERROR_NOT_ALL_ASSIGNED = 1300;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    /// <summary>
    /// Try to enable SeBackupPrivilege on the current process. Returns false
    /// when the privilege is not held (non-admin token) or cannot be enabled;
    /// callers then fall back to ACE stripping.
    /// </summary>
    public static bool TryEnableSeBackupPrivilege()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, out IntPtr token))
            return false;

        try
        {
            if (!LookupPrivilegeValueW(null, "SeBackupPrivilege", out long luid))
                return false;

            var tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Privileges = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = SE_PRIVILEGE_ENABLED },
            };

            if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                return false;

            // AdjustTokenPrivileges succeeds even when the privilege was not in
            // the token; the real result is in the last error.
            return Marshal.GetLastWin32Error() != ERROR_NOT_ALL_ASSIGNED;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    /// <summary>Open a file or directory with backup intent (DACL bypassed).</summary>
    public static SafeFileHandle OpenBackup(string apiPath)
    {
        IntPtr handle = CreateFileW(
            apiPath,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN,
            IntPtr.Zero);

        if (handle == new IntPtr(-1))
            throw new FolderLockException($"backup open failed for '{apiPath}': " +
                                          new Win32Exception(Marshal.GetLastWin32Error()).Message);

        return new SafeFileHandle(handle, ownsHandle: true);
    }

    /// <summary>A streaming read-only view of a (possibly locked) file.</summary>
    public static FileStream OpenBackupFile(string apiPath)
        => new(OpenBackup(apiPath), FileAccess.Read, bufferSize: 65536);

    public readonly record struct DirEntry(string Name, bool IsDirectory, long Size, DateTime LastWriteUtc);

    /// <summary>
    /// Enumerate a directory through a backup handle (works on denied dirs),
    /// then stat each child through its own backup handle.
    /// </summary>
    public static List<DirEntry> EnumerateBackup(string apiPath)
    {
        var names = new List<string>();

        using (SafeFileHandle dirHandle = OpenBackup(apiPath))
        {
            IntPtr raw = dirHandle.DangerousGetHandle();
            var buffer = new byte[65536];

            while (true)
            {
                if (!ReadFile(raw, buffer, buffer.Length, out int read, IntPtr.Zero))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_HANDLE_EOF)
                        break;
                    throw new FolderLockException($"directory read failed: {new Win32Exception(error).Message}");
                }
                if (read == 0)
                    break;

                int offset = 0;
                while (offset < read)
                {
                    uint nextEntryOffset = BitConverter.ToUInt32(buffer, offset);
                    uint fileNameLength = BitConverter.ToUInt32(buffer, offset + 8);
                    string name = Encoding.Unicode.GetString(buffer, offset + 16, (int)fileNameLength);

                    if (name is not "." and not "..")
                        names.Add(name);

                    if (nextEntryOffset == 0)
                        break;
                    offset += (int)nextEntryOffset;
                }
            }
        }

        var entries = new List<DirEntry>(names.Count);
        foreach (string name in names)
        {
            string child = Path.Combine(apiPath, name);
            try
            {
                using SafeFileHandle handle = OpenBackup(child);
                if (!GetFileInformationByHandle(handle.DangerousGetHandle(), out BY_HANDLE_FILE_INFORMATION info))
                    continue;

                bool isDirectory = (info.dwFileAttributes & (uint)FileAttributes.Directory) != 0;
                long size = isDirectory ? 0 : ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
                entries.Add(new DirEntry(name, isDirectory, size, DateTime.FromFileTime(info.ftLastWriteTime).ToUniversalTime()));
            }
            catch (FolderLockException)
            {
                // Child vanished between enumeration and stat — skip it.
            }
        }

        return entries;
    }

    // ------------------------------------------------------------- P/Invoke

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges; // single entry; AdjustTokenPrivileges reads PrivilegeCount of them
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public long Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint dwFileAttributes;
        public long ftCreationTime;
        public long ftLastAccessTime;
        public long ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, int nNumberOfBytesToRead, out int lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out long lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState,
        int BufferLength, IntPtr PreviousState, IntPtr ReturnLength);
}
