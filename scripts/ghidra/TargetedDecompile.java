// Decompile a handful of functions at known addresses without running Ghidra's
// full-binary auto-analysis first. For a large, heavily obfuscated .so the
// whole-program analyzer pass can run far past any reasonable timeout; this
// script is for when the caller already knows the exact entry points (e.g.
// from a live runtime hook) and only wants those specific functions.
//
// Run with analyzeHeadless ... -noanalysis -postScript TargetedDecompile.java
//   <outputPath> <name1>=<0xOFFSET> [<name2>=<0xOFFSET> ...]
// Offsets are relative to the start of the program's loaded memory (the
// address given to -loader-baseAddr for a raw binary) - NOT getImageBase(),
// which is a separate relocation-base concept that stays 0 for a raw binary
// even when -loader-baseAddr placed the actual memory block elsewhere.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;

public class TargetedDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 2) {
            println("usage: TargetedDecompile.java <outputPath> <name>=<0xOFFSET> [...]");
            return;
        }
        String outputPath = a[0];
        Address base = currentProgram.getMemory().getMinAddress();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        StringBuilder out = new StringBuilder();
        out.append("memory base = ").append(base).append(" (image base = ").append(currentProgram.getImageBase()).append(")\n\n");
        for (int i = 1; i < a.length; i++) {
            String[] kv = a[i].split("=", 2);
            if (kv.length != 2) {
                out.append("skipping malformed arg: ").append(a[i]).append("\n\n");
                continue;
            }
            String name = kv[0];
            Address addr;
            try {
                addr = base.add(Long.decode(kv[1]));
            } catch (Exception e) {
                out.append("==== ").append(name).append(" (bad offset ").append(kv[1]).append(") ====\n").append(e).append("\n\n");
                continue;
            }
            out.append("==== ").append(name).append(" @ ").append(addr).append(" (offset ").append(kv[1]).append(") ====\n");
            try {
                Function f = getFunctionAt(addr);
                if (f == null) f = createFunction(addr, name);
                if (f == null) {
                    out.append("createFunction returned null\n\n");
                    continue;
                }
                DecompileResults res = decomp.decompileFunction(f, 180, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    out.append(res.getDecompiledFunction().getC()).append("\n\n");
                } else {
                    out.append("decompile failed: ").append(res == null ? "null result" : res.getErrorMessage()).append("\n\n");
                }
            } catch (Exception e) {
                out.append("EXCEPTION: ").append(e).append("\n\n");
            }
        }
        decomp.dispose();
        try (PrintWriter pw = new PrintWriter(outputPath)) {
            pw.print(out.toString());
        }
        println("wrote " + outputPath);
    }
}
