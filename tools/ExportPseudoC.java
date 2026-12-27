// Export all decompiled functions of the current program to a .c file
//@category Export

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportPseudoC extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String outDirPath = (args.length > 0) ? args[0] : ".";
        File outDir = new File(outDirPath);
        if (!outDir.exists()) {
            outDir.mkdirs();
        }

        String progName = currentProgram.getName();
        File outFile = new File(outDir, progName + ".c");

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        try (PrintWriter pw = new PrintWriter(new FileWriter(outFile))) {
            pw.println("// Decompiled from: " + progName);
            pw.println("// Architecture: " + currentProgram.getLanguageID());
            pw.println();

            FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
            int count = 0;
            while (funcs.hasNext() && !monitor.isCancelled()) {
                Function func = funcs.next();
                if (func.isExternal() || func.isThunk()) {
                    continue;
                }
                DecompileResults res = ifc.decompileFunction(func, 30, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    pw.println("// ============================================================");
                    pw.println("// Function: " + func.getName() + " @ " + func.getEntryPoint());
                    pw.println("// ============================================================");
                    pw.println(res.getDecompiledFunction().getC());
                    pw.println();
                    count++;
                }
            }
            println("Exported " + count + " functions to " + outFile.getAbsolutePath());
        } finally {
            ifc.dispose();
        }
    }
}
