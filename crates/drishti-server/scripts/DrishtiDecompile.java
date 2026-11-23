// Drishti: decompile functions at given addresses and write JSON.
// Args: <out.json> <drishti-image-base-hex> <addr-hex>...
// Addresses are Drishti virtual addresses; they are shifted by the
// difference between Ghidra's image base and Drishti's.
//@category Drishti
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

public class DrishtiDecompile extends GhidraScript {
    private static String esc(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    /** Collect, for every decompiled source line, the addresses its tokens came from. */
    private static void walk(ClangNode n, long delta, Map<Integer, TreeSet<Long>> byLine) {
        if (n instanceof ClangToken) {
            ClangToken t = (ClangToken) n;
            ClangLine ln = t.getLineParent();
            Address a = t.getMinAddress();
            if (ln != null && a != null) {
                byLine.computeIfAbsent(ln.getLineNumber(), k -> new TreeSet<>()).add(a.getOffset() - delta);
            }
        }
        for (int i = 0; i < n.numChildren(); i++) walk(n.Child(i), delta, byLine);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) { println("usage: out.json base addr..."); return; }
        long ourBase = Long.parseUnsignedLong(args[1], 16);
        long delta = currentProgram.getImageBase().getOffset() - ourBase;
        DecompInterface d = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        d.setOptions(opts);
        d.toggleCCode(true);
        // The syntax tree is what carries each token's source address, which is
        // how the UI can sync a pseudocode line to the instruction it came from.
        d.toggleSyntaxTree(true);
        d.setSimplificationStyle("decompile");
        if (!d.openProgram(currentProgram)) { throw new Exception("decompiler failed to start: " + d.getLastMessage()); }
        StringBuilder out = new StringBuilder("{\"image_base\":" + esc(currentProgram.getImageBase().toString()) + ",\"functions\":[");
        for (int i = 2; i < args.length; i++) {
            if (i > 2) out.append(',');
            long va = Long.parseUnsignedLong(args[i], 16);
            out.append("{\"addr\":").append(esc(args[i]));
            try {
                Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(va + delta);
                Function f = getFunctionAt(a);
                // An address another engine reported may sit inside a function
                // rather than exactly on its first instruction. Decompile the
                // containing function instead of failing.
                if (f == null) { f = getFunctionContaining(a); }
                if (f == null) {
                    disassemble(a);
                    f = createFunction(a, null);
                }
                if (f == null) {
                    out.append(",\"error\":\"Ghidra has no function at this address — it lies outside the functions Ghidra found (another engine reported it). Open a function from the list, or try angr or radare2.\"}");
                    continue;
                }
                DecompileResults r = d.decompileFunction(f, 90, monitor);
                if (r == null || !r.decompileCompleted() || r.getDecompiledFunction() == null) {
                    out.append(",\"error\":").append(esc(r == null ? "no result" : r.getErrorMessage())).append('}');
                    continue;
                }
                String code = r.getDecompiledFunction().getC();
                out.append(",\"name\":").append(esc(f.getName()));
                out.append(",\"signature\":").append(esc(r.getDecompiledFunction().getSignature()));
                out.append(",\"code\":").append(esc(code));
                // Line -> addresses, so the UI can sync a pseudocode line to the
                // instruction(s) it was built from. Entries outside the printed
                // text are dropped rather than reported as a wrong line.
                Map<Integer, TreeSet<Long>> byLine = new TreeMap<>();
                ghidra.app.decompiler.ClangTokenGroup group = r.getCCodeMarkup();
                if (group != null) walk(group, delta, byLine);
                int lines = code.split("\n", -1).length;
                out.append(",\"line_map\":[");
                boolean firstLine = true;
                for (Map.Entry<Integer, TreeSet<Long>> e : byLine.entrySet()) {
                    if (e.getKey() < 1 || e.getKey() > lines) continue;
                    if (!firstLine) out.append(',');
                    firstLine = false;
                    out.append("{\"line\":").append(e.getKey()).append(",\"addrs\":[");
                    boolean firstAddr = true;
                    for (Long xaddr : e.getValue()) {
                        if (!firstAddr) out.append(',');
                        firstAddr = false;
                        out.append(esc(String.format("%x", xaddr)));
                    }
                    out.append("]}");
                }
                out.append("]}");
            } catch (Exception e) {
                out.append(",\"error\":").append(esc(e.toString())).append('}');
            }
        }
        out.append("]}");
        d.dispose();
        try (Writer w = new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8)) {
            w.write(out.toString());
        }
    }
}
