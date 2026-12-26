// Decompile a handful of functions at known addresses without running Ghidra's
// full-binary auto-analysis first. For a large, heavily obfuscated .so the
// whole-program analyzer pass can run far past any reasonable timeout; this
// script is for when the caller already knows the exact entry points (e.g.
// from a live runtime hook) and only wants those specific functions.
//
// The program imported via -import/-loader-baseAddr supplies one memory
// block. A dumped region of live process memory is rarely contiguous end to
// end (unmapped gaps between executable mappings), so a function can easily
// call out to a different mapping than the one its own entry point sits in.
// Extra "block:" args map additional dumped pieces into the same program at
// their own real addresses before anything is decompiled, so those calls
// resolve instead of hitting "non-existing memory".
//
// Run with analyzeHeadless ... -noanalysis -postScript TargetedDecompile.java
//   <outputPath> [block:<hexABSADDR>:<filePath>]* <name>=<hexABSADDR> [...]
// All addresses are absolute runtime addresses, not offsets from any base.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.File;
import java.io.FileInputStream;
import java.io.PrintWriter;

public class TargetedDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 2) {
            println("usage: TargetedDecompile.java <outputPath> [block:<hexADDR>:<filePath>]* <name>=<hexADDR> [...]");
            return;
        }
        String outputPath = a[0];
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Memory mem = currentProgram.getMemory();
        StringBuilder out = new StringBuilder();

        int blockNum = 0;
        for (int i = 1; i < a.length; i++) {
            if (!a[i].startsWith("block:")) continue;
            String[] parts = a[i].substring(6).split(":", 2);
            Address blockAddr = space.getAddress(Long.decode(parts[0]));
            File file = new File(parts[1]);
            try (FileInputStream fis = new FileInputStream(file)) {
                MemoryBlock b = mem.createInitializedBlock("extra" + (blockNum++), blockAddr, fis, file.length(), monitor, false);
                b.setRead(true);
                b.setWrite(false);
                b.setExecute(true);
                out.append("mapped block at ").append(blockAddr).append(" size ").append(file.length()).append(" from ").append(parts[1]).append("\n");
            } catch (Exception e) {
                out.append("FAILED to map block ").append(a[i]).append(": ").append(e).append("\n");
            }
        }
        out.append("\n");

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        for (int i = 1; i < a.length; i++) {
            if (a[i].startsWith("block:")) continue;
            String[] kv = a[i].split("=", 2);
            if (kv.length != 2) {
                out.append("skipping malformed arg: ").append(a[i]).append("\n\n");
                continue;
            }
            String name = kv[0];
            Address addr;
            try {
                addr = space.getAddress(Long.decode(kv[1]));
            } catch (Exception e) {
                out.append("==== ").append(name).append(" (bad address ").append(kv[1]).append(") ====\n").append(e).append("\n\n");
                continue;
            }
            out.append("==== ").append(name).append(" @ ").append(addr).append(" ====\n");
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
