using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// Pass the supplied loopback demo. Starting a core applies the supplied configuration.
internal static class Client
{
    private const string Library = "xray_ffi";
    private const ulong ConnectionManagement = 1UL << 14;
    private const int BufferTooSmall = 7;
    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern uint xray_ffi_version_major();
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern uint xray_ffi_version_minor();
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern ulong xray_ffi_capabilities();
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr xray_core_new(ref IntPtr error);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int xray_core_load_config_json(IntPtr core, [In] byte[] json, ref IntPtr error);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int xray_core_start(IntPtr core, ref IntPtr error);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int xray_core_outbound_accounting_snapshot_json(
        IntPtr core, [Out] byte[] buffer, UIntPtr capacity, out UIntPtr written, ref IntPtr error);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int xray_core_stop(IntPtr core, ref IntPtr error);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern void xray_core_free(IntPtr core);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern void xray_error_free(IntPtr error);

    private static void Check(string operation, int status)
    {
        // Avoid printing native diagnostics that may contain profile data.
        if (status != 0)
            throw new InvalidOperationException(operation + " failed with XrayStatus " + status);
    }

    private static string Snapshot(IntPtr core)
    {
        byte[] buffer = null;
        // Query the size, then allow two retries if counters grow between calls.
        for (int attempt = 0; attempt < 4; attempt++)
        {
            IntPtr error = IntPtr.Zero;
            try
            {
                UIntPtr written;
                UIntPtr capacity = buffer == null ? UIntPtr.Zero : new UIntPtr((uint)buffer.Length);
                int status = xray_core_outbound_accounting_snapshot_json(
                    core, buffer, capacity, out written, ref error);
                if (status != BufferTooSmall)
                    Check("snapshot", status);
                int count = checked((int)written.ToUInt64());
                if (buffer != null && status == 0)
                    return Utf8.GetString(buffer, 0, count);
                // The native length excludes the trailing NUL.
                buffer = new byte[checked(count + 1)];
            }
            finally
            {
                if (error != IntPtr.Zero) xray_error_free(error);
            }
        }
        throw new InvalidOperationException("Accounting snapshot kept growing.");
    }

    private static void Run(byte[] json)
    {
        if (xray_ffi_version_major() != 1 || xray_ffi_version_minor() < 21 ||
            (xray_ffi_capabilities() & ConnectionManagement) == 0)
            throw new InvalidOperationException("Expected ABI 1.21+ with connection management.");

        IntPtr error = IntPtr.Zero;
        IntPtr core = xray_core_new(ref error);
        try
        {
            if (core == IntPtr.Zero) throw new InvalidOperationException("xray_core_new failed.");
            Check("load", xray_core_load_config_json(core, json, ref error));
            Check("start", xray_core_start(core, ref error));
            try
            {
                Console.WriteLine(Snapshot(core));
            }
            finally
            {
                Check("stop", xray_core_stop(core, ref error));
            }
        }
        finally
        {
            if (error != IntPtr.Zero) xray_error_free(error);
            if (core != IntPtr.Zero) xray_core_free(core);
        }
    }

    private static int Main(string[] args)
    {
        if (args.Length != 1)
        {
            Console.Error.WriteLine("Usage: Client <demo.json>");
            return 2;
        }
        try
        {
            Console.OutputEncoding = Utf8;
            string json = File.ReadAllText(args[0], Utf8);
            if (json.IndexOf('\0') >= 0) throw new InvalidDataException("Embedded NUL in JSON.");
            Run(Utf8.GetBytes(json + "\0"));
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }
}
