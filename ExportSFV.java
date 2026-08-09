import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.data.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.lang.Register;
import ghidra.util.task.TaskMonitor;
import ghidra.app.decompiler.*;
import com.google.gson.*;
import java.io.*;
import java.nio.*;
import java.util.*;

public class ExportSFV extends GhidraScript {

    @Override
    public void run() throws Exception {
        // ── 1. Parse arguments ─────────────────────────────────────────
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("Usage: ExportSFV.java <output.jsonl> <brain_folder> [<vtables_naming.json>]");
            return;
        }
        String outputPath = args[0];
        String brainDirPath = args[1];
        String namingJsonPath = (args.length >= 3) ? args[2] : null;

        // ── 2. Open output file and write startup marker ────────────────
        PrintWriter writer = null;
        try {
            writer = new PrintWriter(new BufferedWriter(new FileWriter(outputPath)), true);
            writer.println("{\"type\":\"startup\",\"msg\":\"Script started\"}");
            println("ExportSFV: writing to " + outputPath);

            Program program = getCurrentProgram();
            program.setTemporary(true);
            Listing listing = program.getListing();
            FunctionManager funcMan = program.getFunctionManager();
            ReferenceManager refMan = program.getReferenceManager();
            Memory memory = program.getMemory();
            int pointerSize = program.getDefaultPointerSize();
            TaskMonitor monitor = TaskMonitor.DUMMY;

            // ── 3. Load naming map (method count -> interface name) ─────
            Map<Integer, String> countToName = new HashMap<>();
            if (namingJsonPath != null) {
                File f = new File(namingJsonPath);
                if (f.exists()) {
                    JsonObject root = JsonParser.parseReader(new FileReader(f)).getAsJsonObject();
                    for (String iface : root.keySet()) {
                        JsonObject layout = root.getAsJsonObject(iface);
                        countToName.put(layout.entrySet().size(), iface);
                    }
                    println("Loaded naming map: " + countToName.size() + " entries.");
                }
            }

            // ── 4. Export functions ────────────────────────────────────
            println("Exporting functions...");
            for (Function func : funcMan.getFunctions(true)) {
                JsonObject obj = new JsonObject();
                obj.addProperty("type", "function");
                obj.addProperty("addr", func.getEntryPoint().toString());
                obj.addProperty("name", func.getName());
                obj.addProperty("signature", func.getSignature().getPrototypeString());
                obj.addProperty("size", func.getBody().getNumAddresses());
                obj.addProperty("isThunk", func.isThunk());
                obj.addProperty("isExternal", func.isExternal());

                // callees
                JsonArray callees = new JsonArray();
                Set<Function> called = func.getCalledFunctions(monitor);
                if (called != null) called.forEach(c -> callees.add(c.getEntryPoint().toString()));
                obj.add("callees", callees);

                // callers
                JsonArray callers = new JsonArray();
                Set<Function> calling = func.getCallingFunctions(monitor);
                if (calling != null) calling.forEach(c -> callers.add(c.getEntryPoint().toString()));
                obj.add("callers", callers);

                // ---- Static Brain Annotations ----
                addAnnotations(func, obj, brainDirPath);
                addShapeAnnotations(func, obj, brainDirPath);

                

                writer.println(obj.toString());
            }

            // ── 5. Export strings ──────────────────────────────────────
            println("Exporting strings...");
            DataIterator dataIt = listing.getDefinedData(true);
            while (dataIt.hasNext()) {
                Data data = dataIt.next();
                if (data.getValue() instanceof String) {
                    JsonObject obj = new JsonObject();
                    obj.addProperty("type", "string");
                    obj.addProperty("addr", data.getAddress().toString());
                    obj.addProperty("content", (String) data.getValue());
                    obj.addProperty("length", data.getLength());
                    JsonArray refs = new JsonArray();
                    ReferenceIterator strRefs = refMan.getReferencesTo(data.getAddress());
                    while (strRefs.hasNext()) {
                        Address from = strRefs.next().getFromAddress();
                        Function f = funcMan.getFunctionContaining(from);
                        if (f != null) refs.add(f.getEntryPoint().toString());
                    }
                    obj.add("referencingFunctions", refs);
                    writer.println(obj.toString());
                }
            }

            // ── 6. Export vtables (auto‑detection + named COM interfaces) ──
            println("Exporting vtables...");

            // 6a. Auto‑detect internal vtables
            Map<Address, Integer> detectedVtables = new LinkedHashMap<>();
            Map<Address, Set<Address>> vtableToFuncs = new HashMap<>();
            try {
                println("Scanning for internal vtables...");
                Set<Long> knownCodeOffsets = new HashSet<>();
                for (Function func : funcMan.getFunctions(true)) {
                    if (!func.isExternal()) {
                        knownCodeOffsets.add(func.getEntryPoint().getOffset());
                    }
                }
                println("Known code pointers: " + knownCodeOffsets.size());

                for (MemoryBlock block : memory.getBlocks()) {
                    if (!block.isLoaded() || !block.isInitialized() ||
                        block.isExecute() || block.isWrite()) {
                        continue;
                    }
                    long size = block.getSize();
                    if (size < pointerSize * 2) continue;

                    byte[] bytes = new byte[(int) size];
                    block.getBytes(block.getStart(), bytes);
                    ByteBuffer bb = ByteBuffer.wrap(bytes);
                    bb.order(ByteOrder.LITTLE_ENDIAN);

                    int offsetInBlock = 0;
                    int runStart = -1;
                    int runLen = 0;

                    while (bb.hasRemaining()) {
                        long val = (pointerSize == 4) ? (bb.getInt() & 0xFFFFFFFFL) : bb.getLong();
                        boolean isValid = knownCodeOffsets.contains(val);
                        if (isValid) {
                            if (runStart == -1) runStart = offsetInBlock;
                            runLen++;
                        } else {
                            if (runLen >= 2) {
                                Address startAddr = block.getStart().add(runStart);
                                detectedVtables.put(startAddr, runLen);
                            }
                            runStart = -1;
                            runLen = 0;
                        }
                        offsetInBlock += pointerSize;
                    }
                    if (runLen >= 2) {
                        Address startAddr = block.getStart().add(runStart);
                        detectedVtables.put(startAddr, runLen);
                    }
                }
                println("Candidate vtable arrays found: " + detectedVtables.size());

                println("Filtering by code references...");
                Iterator<Map.Entry<Address, Integer>> iter = detectedVtables.entrySet().iterator();
                while (iter.hasNext()) {
                    Map.Entry<Address, Integer> entry = iter.next();
                    Address vAddr = entry.getKey();
                    Set<Address> refFuncs = new HashSet<>();
                    ReferenceIterator refs = refMan.getReferencesTo(vAddr);
                    while (refs.hasNext()) {
                        Reference ref = refs.next();
                        Address from = ref.getFromAddress();
                        Instruction instr = listing.getInstructionAt(from);
                        if (instr != null) {
                            Function func = funcMan.getFunctionContaining(from);
                            if (func != null) refFuncs.add(func.getEntryPoint());
                        }
                    }
                    if (refFuncs.isEmpty()) {
                        iter.remove();
                    } else {
                        vtableToFuncs.put(vAddr, refFuncs);
                    }
                }
                println("Valid vtables (with code references): " + detectedVtables.size());
            } catch (Exception e) {
                println("Vtable detection failed: " + e.getMessage());
                e.printStackTrace();
                detectedVtables.clear();
                vtableToFuncs.clear();
            }

            // 6b. Write detected internal vtables
            for (Map.Entry<Address, Integer> entry : detectedVtables.entrySet()) {
                Address addr = entry.getKey();
                int methodCount = entry.getValue();
                String name = countToName.getOrDefault(methodCount, "VTable_" + addr.toString());
                JsonObject obj = new JsonObject();
                obj.addProperty("type", "vtable");
                obj.addProperty("addr", addr.toString());
                obj.addProperty("methodCount", methodCount);
                obj.addProperty("name", name);
                JsonArray refs = new JsonArray();
                for (Address fAddr : vtableToFuncs.get(addr)) refs.add(fAddr.toString());
                obj.add("referencingFunctions", refs);
                writer.println(obj.toString());
            }

            // 6c. Always output known COM interfaces (if not already present)
            if (!countToName.isEmpty()) {
                for (Map.Entry<Integer, String> entry : countToName.entrySet()) {
                    int methodCount = entry.getKey();
                    String name = entry.getValue();
                    boolean alreadyOutput = false;
                    for (Address addr : detectedVtables.keySet()) {
                        if (detectedVtables.get(addr) == methodCount) {
                            alreadyOutput = true;
                            break;
                        }
                    }
                    if (alreadyOutput) continue;

                    JsonObject obj = new JsonObject();
                    obj.addProperty("type", "vtable");
                    obj.addProperty("addr", "unknown");
                    obj.addProperty("methodCount", methodCount);
                    obj.addProperty("name", name);
                    obj.add("referencingFunctions", new JsonArray());
                    writer.println(obj.toString());
                }
            } else if (detectedVtables.isEmpty()) {
                JsonObject obj = new JsonObject();
                obj.addProperty("type", "vtable");
                obj.addProperty("addr", "none");
                obj.addProperty("methodCount", 0);
                obj.addProperty("name", "No vtable data");
                obj.add("referencingFunctions", new JsonArray());
                writer.println(obj.toString());
            }

            println("Export finished.");
        } catch (Throwable t) {
            String msg = "ExportSFV ERROR: " + t.getMessage();
            println(msg);
            printerr(msg);
            if (writer != null) {
                writer.println("{\"type\":\"error\",\"message\":\"" + escapeJson(t.getMessage()) + "\"}");
            }
            throw new RuntimeException(t);
        } finally {
            if (writer != null) writer.close();
        }
    }

    // ── Static Brain Annotation Helpers (brainDirPath is now a parameter) ──
    private static Map<Long, String> brainConstants = null;
    private static Map<String, List<Integer>> stlShapes = null;

    private void addAnnotations(Function func, JsonObject funcObj, String brainDirPath) {
        if (brainConstants == null) {
            brainConstants = loadBrainConstants(brainDirPath);
        }

        Set<String> annotations = new LinkedHashSet<>();
        try {
            Listing listing = getCurrentProgram().getListing();
            InstructionIterator instIt = listing.getInstructions(func.getBody(), true);
            while (instIt.hasNext()) {
                Instruction inst = instIt.next();
                int numOps = inst.getNumOperands();
                for (int i = 0; i < numOps; i++) {
                    Scalar scalar = inst.getScalar(i);
                    if (scalar != null) {
                        long val = scalar.getUnsignedValue();
                        String name = brainConstants.get(val);
                        if (name != null) {
                            annotations.add(name);
                        }
                    }
                }
            }
        } catch (Exception e) {
            println("Annotation error for " + func.getName() + ": " + e.getMessage());
        }

        JsonArray arr = new JsonArray();
        for (String s : annotations) arr.add(s);
        funcObj.add("annotations", arr);
    }

    private Map<Long, String> loadBrainConstants(String brainDirPath) {
        Map<Long, String> map = new HashMap<>();
        try {
            File brainDir = new File(brainDirPath);
            if (!brainDir.exists() || !brainDir.isDirectory()) {
                println("Brain directory not found: " + brainDirPath);
                return map;
            }

            String[] filenames = {"constants_graphics.json", "constants_win32.json",
                                  "constants_physics_math.json", "msvc_stdlib_shapes.json"};
            for (String fn : filenames) {
                File f = new File(brainDir, fn);
                if (!f.exists()) continue;
                try (FileReader fr = new FileReader(f)) {
                    JsonObject root = JsonParser.parseReader(fr).getAsJsonObject();
                    int loaded = 0;
                    for (String key : root.keySet()) {
                        JsonElement value = root.get(key);
                        // If the value is a JSON object (nested), iterate its entries
                        if (value.isJsonObject()) {
                            JsonObject inner = value.getAsJsonObject();
                            for (String innerKey : inner.keySet()) {
                                try {
                                    long val = Long.decode(innerKey);
                                    String label = inner.get(innerKey).getAsString();
                                    map.put(val, label);
                                    loaded++;
                                } catch (NumberFormatException e) {
                                    // skip non-hex keys inside nested objects
                                }
                            }
                        } else if (value.isJsonPrimitive()) {
                            // Flat file: key is hex string, value is label
                            try {
                                long val = Long.decode(key);
                                String label = value.getAsString();
                                map.put(val, label);
                                loaded++;
                            } catch (NumberFormatException e) {
                                // skip non-hex keys (like "D3DRENDERSTATETYPE")
                            }
                        }
                    }
                    println("Loaded " + loaded + " constants from " + fn);
                } catch (Exception e) {
                    println("Skipping " + fn + ": " + e.getMessage());
                }
            }
        } catch (Exception e) {
            println("Failed to load brain constants: " + e.getMessage());
        }
        return map;
    }

    private void addShapeAnnotations(Function func, JsonObject funcObj, String brainDirPath) {
        if (stlShapes == null) {
            stlShapes = loadStlShapes(brainDirPath);
        }

        Set<String> shapeHits = new LinkedHashSet<>();
        try {
            Listing listing = getCurrentProgram().getListing();
            Map<String, Set<Integer>> regOffsets = new HashMap<>();

            InstructionIterator instIt = listing.getInstructions(func.getBody(), true);
            while (instIt.hasNext()) {
                Instruction inst = instIt.next();
                int numOps = inst.getNumOperands();
                for (int i = 0; i < numOps; i++) {
                    Object[] opObjs = inst.getOpObjects(i);
                    if (opObjs.length >= 2) {
                        Register base = null;
                        long offset = 0;
                        boolean hasScalar = false;

                        for (Object op : opObjs) {
                            if (op instanceof Register) {
                                base = (Register) op;
                            } else if (op instanceof Scalar) {
                                offset = ((Scalar) op).getUnsignedValue();
                                hasScalar = true;
                            }
                        }
                        if (base != null && hasScalar) {
                            String regName = base.getName();
                            regOffsets.computeIfAbsent(regName, k -> new HashSet<>())
                                      .add((int) offset);
                        }
                    }
                }
            }

            for (Map.Entry<String, Set<Integer>> entry : regOffsets.entrySet()) {
                Set<Integer> offsets = entry.getValue();
                for (Map.Entry<String, List<Integer>> shape : stlShapes.entrySet()) {
                    if (offsets.containsAll(shape.getValue())) {
                        shapeHits.add(shape.getKey());
                    }
                }
            }
        } catch (Exception e) {
            println("Shape annotation error for " + func.getName() + ": " + e.getMessage());
        }

        // Merge into annotations array
        JsonArray existing = (JsonArray) funcObj.get("annotations");
        if (existing == null) {
            existing = new JsonArray();
            funcObj.add("annotations", existing);
        }
        for (String s : shapeHits) {
            existing.add(s);
        }
    }

    private Map<String, List<Integer>> loadStlShapes(String brainDirPath) {
        Map<String, List<Integer>> shapes = new LinkedHashMap<>();
        try {
            File shapeFile = new File(brainDirPath, "msvc_stdlib_shapes.json");
            if (!shapeFile.exists()) {
                println("STL shapes file not found, skipping shape annotations.");
                return shapes;
            }
            try (FileReader fr = new FileReader(shapeFile)) {
                JsonObject root = JsonParser.parseReader(fr).getAsJsonObject();
                for (String name : root.keySet()) {
                    JsonArray arr = root.getAsJsonArray(name);
                    List<Integer> offsets = new ArrayList<>();
                    for (JsonElement e : arr) offsets.add(e.getAsInt());
                    shapes.put(name, offsets);
                }
                println("Loaded " + shapes.size() + " STL shape definitions.");
            }
        } catch (Exception e) {
            println("Failed to load STL shapes: " + e.getMessage());
        }
        return shapes;
    }

    private String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}