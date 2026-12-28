// Optional test-host source. Invoke on one serial QA queue inside the extension.
// Keep the handle owned by the bridge and stop sampling before freeing it.
#if os(iOS)
import CryptoKit
import Darwin
import Foundation
import os

@available(iOSApplicationExtension 16.0, *)
final class PacketTunnelTrace {
    enum Event: String { case begin, sample, end }
    private let output: FileHandle
    private let context: [String: Any]
    private var active: String?
    private(set) var peakFootprintBytes: UInt64 = 0

    init(file: URL, runID: String, commit: String, profile: String,
         configBytes: Data, chromeParrot: Bool?, outboundCount: Int) throws {
        // A separate file per process avoids interleaving restarts.
        try Data().write(to: file, options: .withoutOverwriting)
        output = try FileHandle(forWritingTo: file)
        let hash = SHA256.hash(data: configBytes).map { String(format: "%02x", $0) }.joined()
        context = ["run_id": runID, "commit": commit, "platform": "ios",
                   "pid": getpid(), "profile": profile, "config_sha256": hash,
                   "outbound_count": outboundCount, "chrome_parrot": chromeParrot.map { $0 ? "on" : "off" } ?? "unknown"]
    }

    /// The bridge supplies numeric node and flow IDs only. Never log destinations or credentials.
    func record(_ event: Event, phase: String, counters: [String: UInt64],
                flow: UInt64? = nil, node: UInt32? = nil) throws {
        guard (event == .begin ? active == nil : active == phase) else {
            throw CocoaError(.coderInvalidValue)
        }
        var entry = context
        entry["phase"] = phase
        entry["event"] = event.rawValue
        entry["monotonic_ns"] = DispatchTime.now().uptimeNanoseconds
        entry["flow_id"] = flow
        entry["node_index"] = node
        entry["counters"] = counters
        entry["available_bytes"] = os_proc_available_memory()
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        if status == KERN_SUCCESS {
            let footprint = UInt64(info.phys_footprint)
            peakFootprintBytes = max(peakFootprintBytes, footprint, UInt64(max(0, info.ledger_phys_footprint_peak)))
            entry["footprint_bytes"] = footprint
            entry["peak_footprint_bytes"] = peakFootprintBytes
            entry["resident_bytes"] = UInt64(info.resident_size)
        } else {
            entry["task_info_error"] = status
        }
        var row = try JSONSerialization.data(withJSONObject: entry)
        row.append(0x0a)
        try output.write(contentsOf: row)
        if event != .sample { try output.synchronize() }
        active = event == .end ? nil : phase
    }

    func close() throws {
        try output.synchronize()
        try output.close()
    }
}
#endif
