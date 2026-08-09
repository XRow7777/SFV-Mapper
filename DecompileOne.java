import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.address.Address;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;

public class DecompileOne extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("Usage: DecompileOne <function_address_hex> <output_file>");
            return;
        }
        String addrStr = args[0];
        String outputPath = args[1];

        File outFile = new File(outputPath);
        // Ensure parent directory exists
        if (outFile.getParentFile() != null) {
            outFile.getParentFile().mkdirs();
        }

        try {
            Address funcAddr = getCurrentProgram().getAddressFactory()
                .getDefaultAddressSpace().getAddress(addrStr);
            Function func = getCurrentProgram().getFunctionManager().getFunctionAt(funcAddr);
            if (func == null) {
                try (FileWriter fw = new FileWriter(outFile)) {
                    fw.write("ERROR: Function not found at " + addrStr);
                }
                return;
            }

            DecompInterface decomp = new DecompInterface();
            decomp.setOptions(new DecompileOptions());
            decomp.openProgram(getCurrentProgram());
            DecompileResults results = decomp.decompileFunction(func, 5, TaskMonitor.DUMMY);
            if (results != null && results.getDecompiledFunction() != null) {
                String cCode = results.getDecompiledFunction().getC();
                try (FileWriter fw = new FileWriter(outFile)) {
                    fw.write(cCode);
                }
            } else {
                String err = (results != null) ? results.getErrorMessage() : "Unknown decompiler error";
                try (FileWriter fw = new FileWriter(outFile)) {
                    fw.write("ERROR: Decompilation failed: " + err);
                }
            }
            decomp.dispose();
        } catch (Exception e) {
            try (FileWriter fw = new FileWriter(outFile)) {
                fw.write("ERROR: " + e.getMessage());
            }
            e.printStackTrace();
        }
    }
}