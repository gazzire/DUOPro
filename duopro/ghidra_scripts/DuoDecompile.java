// Writes decompiled functions to a file. Settings come from environment variables.
// @category DUOPro
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.util.DefinedStringIterator;
import java.io.PrintWriter;
import java.util.LinkedHashSet;
import java.util.Set;

public class DuoDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String word = System.getenv().getOrDefault("DUOPRO_WORD", "").toLowerCase();
        int limit = Integer.parseInt(System.getenv().getOrDefault("DUOPRO_LIMIT", "10"));
        Set<Function> chosen = new LinkedHashSet<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (chosen.size() >= limit) break;
            if (!f.isThunk() && !f.isExternal() && (word.isEmpty() || f.getName(true).toLowerCase().contains(word)))
                chosen.add(f);
        }
        if (!word.isEmpty()) {
            // functions that use a text containing the word
            for (Data data : DefinedStringIterator.forProgram(currentProgram)) {
                if (chosen.size() >= limit) break;
                if (!String.valueOf(data.getValue()).toLowerCase().contains(word)) continue;
                for (Reference ref : getReferencesTo(data.getAddress())) {
                    Function f = getFunctionContaining(ref.getFromAddress());
                    if (f != null && chosen.size() < limit) chosen.add(f);
                }
            }
        }
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(System.getenv("DUOPRO_OUT"), "UTF-8")) {
            for (Function f : chosen) {
                DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
                out.println("// ===== " + f.getName(true) + " @ " + f.getEntryPoint());
                out.println(result.decompileCompleted() ? result.getDecompiledFunction().getC() : "// could not decompile\n");
            }
        } finally {
            decompiler.dispose();
        }
    }
}
