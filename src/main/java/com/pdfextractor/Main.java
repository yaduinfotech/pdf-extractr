package com.pdfextractor;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.pdfextractor.crypto.DscCredentials;
import com.pdfextractor.crypto.DscLoader;
import com.pdfextractor.format.ReportPrinter;
import com.pdfextractor.model.DscDescriptor;
import com.pdfextractor.model.FormFillResult;
import com.pdfextractor.model.PdfExtractionResult;
import com.pdfextractor.model.PdfSignResult;
import com.pdfextractor.server.PdfRestServer;

import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.stream.Collectors;

/**
 * CLI entry point for inspecting, filling form fields, listing DSCs, and appending DSC signatures on PDFs.
 */
public class Main {

    private static final Gson GSON = new Gson();
    private static final Type MAP_TYPE = new TypeToken<Map<String, Object>>() {
    }.getType();

    public static void main(String[] args) {
        if (args.length == 0) {
            printUsage();
            System.exit(1);
        }

        String command = args[0];
        if ("-h".equals(command) || "--help".equals(command)) {
            printUsage();
            return;
        }

        try {
            switch (command) {
                case "inspect" -> runInspect(sliceArgs(args, 1));
                case "fill" -> runFill(sliceArgs(args, 1));
                case "sign", "fill-and-sign" -> runSign(sliceArgs(args, 1));
                case "list-dsc" -> runListDsc(sliceArgs(args, 1));
                case "serve" -> runServe(sliceArgs(args, 1));
                default -> runInspect(args);
            }
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            System.exit(2);
        }
    }

    private static void runInspect(String[] args) throws IOException {
        Path pdfPath = null;
        Path outPath = null;
        String password = null;
        boolean json = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                case "--json" -> json = true;
                case "--password", "-p" -> password = requireValue(args, ++i, arg);
                case "--out", "-o" -> outPath = Path.of(requireValue(args, ++i, arg));
                case "--file", "-f" -> pdfPath = Path.of(requireValue(args, ++i, arg));
                default -> {
                    if (arg.startsWith("-")) {
                        throw new IllegalArgumentException("Unknown option: " + arg);
                    }
                    pdfPath = Path.of(arg);
                }
            }
        }

        Path validatedPdf = requireExistingFile(pdfPath, "PDF file");
        PdfExtractorService service = new PdfExtractorService();
        PdfExtractionResult result = service.extract(validatedPdf, password);
        String formatted = json
                ? ReportPrinter.toJson(result)
                : ReportPrinter.toHumanReadable(result);
        emitOutput(formatted, outPath, "Extraction report");
    }

    private static void runFill(String[] args) throws IOException {
        Path inputPdf = null;
        Path outPdf = null;
        Path fieldsJsonPath = null;
        String password = null;
        boolean flatten = false;
        boolean incremental = false;
        boolean ignoreMissing = false;
        boolean json = false;
        Map<String, String> fields = new LinkedHashMap<>();

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                case "-f", "--file" -> inputPdf = Path.of(requireValue(args, ++i, arg));
                case "-o", "--out" -> outPdf = Path.of(requireValue(args, ++i, arg));
                case "-p", "--password" -> password = requireValue(args, ++i, arg);
                case "--field" -> parseFieldAssignment(requireValue(args, ++i, arg), fields);
                case "--fields-json" -> fieldsJsonPath = Path.of(requireValue(args, ++i, arg));
                case "--flatten" -> flatten = true;
                case "--incremental" -> incremental = true;
                case "--ignore-missing" -> ignoreMissing = true;
                case "--json" -> json = true;
                default -> {
                    if (arg.startsWith("-")) {
                        throw new IllegalArgumentException("Unknown option: " + arg);
                    }
                    inputPdf = Path.of(arg);
                }
            }
        }

        Path validatedIn = requireExistingFile(inputPdf, "input PDF");
        if (outPdf == null) {
            throw new IllegalArgumentException("Missing required --out <output-pdf> path.");
        }
        Map<String, String> allFields = mergeFields(fieldsJsonPath, fields);
        if (allFields.isEmpty()) {
            throw new IllegalArgumentException("No form fields specified. Use --field name=value or --fields-json <file>.");
        }

        PdfFormFillService service = new PdfFormFillService();
        FormFillResult result = service.fill(validatedIn, outPdf, allFields, password, flatten, ignoreMissing, incremental);
        String output = json ? ReportPrinter.toJson(result) : ReportPrinter.toHumanReadable(result);
        System.out.println(output);
    }

    private static void runSign(String[] args) throws Exception {
        Path inputPdf = null;
        Path outPdf = null;
        Path fieldsJsonPath = null;
        String pdfPassword = null;
        boolean ignoreMissing = false;
        boolean json = false;
        Map<String, String> fields = new LinkedHashMap<>();

        DscOptions dscOpts = new DscOptions();
        String sigField = null;
        int sigPage = 1;
        float[] sigRect = null;
        boolean visibleFlag = false;
        boolean invisibleFlag = false;
        String signerName = null;
        String reason = null;
        String location = null;
        String contact = null;
        String subFilter = "adbe.pkcs7.detached";
        Integer certifyPermission = null;
        String tsaUrl = null;
        boolean airgapped = Boolean.parseBoolean(System.getenv().getOrDefault("AIRGAPPED", "false"));

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                case "-f", "--file" -> inputPdf = Path.of(requireValue(args, ++i, arg));
                case "-o", "--out" -> outPdf = Path.of(requireValue(args, ++i, arg));
                case "-p", "--password" -> pdfPassword = requireValue(args, ++i, arg);
                case "--field" -> parseFieldAssignment(requireValue(args, ++i, arg), fields);
                case "--fields-json" -> fieldsJsonPath = Path.of(requireValue(args, ++i, arg));
                case "--ignore-missing" -> ignoreMissing = true;
                case "--json" -> json = true;

                // DSC options
                case "--keystore" -> dscOpts.keystore = Path.of(requireValue(args, ++i, arg));
                case "--keystore-type" -> dscOpts.keystoreType = requireValue(args, ++i, arg);
                case "--keystore-password", "--pin" -> dscOpts.storePassword = requireValue(args, ++i, arg).toCharArray();
                case "--key-password" -> dscOpts.keyPassword = requireValue(args, ++i, arg).toCharArray();
                case "--alias" -> dscOpts.alias = requireValue(args, ++i, arg);
                case "--windows-my" -> dscOpts.windowsMy = true;
                case "--pkcs11-config" -> dscOpts.pkcs11Config = Path.of(requireValue(args, ++i, arg));
                case "--pkcs11-library" -> dscOpts.pkcs11Library = Path.of(requireValue(args, ++i, arg));
                case "--slot" -> dscOpts.slot = Integer.parseInt(requireValue(args, ++i, arg));
                case "--slot-index" -> dscOpts.slotIndex = Integer.parseInt(requireValue(args, ++i, arg));
                case "--cert" -> dscOpts.certPem = Path.of(requireValue(args, ++i, arg));
                case "--key" -> dscOpts.keyPem = Path.of(requireValue(args, ++i, arg));

                // Signature options
                case "--sig-field" -> sigField = requireValue(args, ++i, arg);
                case "--sig-page" -> sigPage = Integer.parseInt(requireValue(args, ++i, arg));
                case "--sig-rect" -> sigRect = parseRect(requireValue(args, ++i, arg));
                case "--visible" -> visibleFlag = true;
                case "--invisible" -> invisibleFlag = true;
                case "--signer-name" -> signerName = requireValue(args, ++i, arg);
                case "--reason" -> reason = requireValue(args, ++i, arg);
                case "--location" -> location = requireValue(args, ++i, arg);
                case "--contact" -> contact = requireValue(args, ++i, arg);
                case "--subfilter" -> subFilter = requireValue(args, ++i, arg);
                case "--certify" -> certifyPermission = Integer.parseInt(requireValue(args, ++i, arg));
                case "--tsa-url" -> tsaUrl = requireValue(args, ++i, arg);
                case "--airgapped" -> airgapped = true;
                default -> {
                    if (arg.startsWith("-")) {
                        throw new IllegalArgumentException("Unknown option: " + arg);
                    }
                    inputPdf = Path.of(arg);
                }
            }
        }

        Path validatedIn = requireExistingFile(inputPdf, "input PDF");
        if (outPdf == null) {
            throw new IllegalArgumentException("Missing required --out <output-pdf> path.");
        }
        if (airgapped && tsaUrl != null && !tsaUrl.isBlank()) {
            throw new IllegalArgumentException("Outbound --tsa-url is disabled in --airgapped mode.");
        }

        DscCredentials dsc = loadDsc(dscOpts);
        Map<String, String> allFields = mergeFields(fieldsJsonPath, fields);
        boolean visible = !invisibleFlag && (visibleFlag || sigRect != null || sigField != null);

        PdfSignService signService = new PdfSignService();
        PdfSignResult result = signService.signAndAppend(new PdfSignService.PdfSignRequest(
                validatedIn,
                outPdf,
                pdfPassword,
                dsc,
                sigField,
                sigPage,
                sigRect,
                visible,
                signerName,
                reason,
                location,
                contact,
                subFilter,
                certifyPermission,
                tsaUrl,
                allFields,
                ignoreMissing
        ));
        String output = json ? ReportPrinter.toJson(result) : ReportPrinter.toHumanReadable(result);
        System.out.println(output);
    }

    private static void runListDsc(String[] args) throws Exception {
        DscOptions dscOpts = new DscOptions();
        boolean json = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                case "--json" -> json = true;
                case "--keystore" -> dscOpts.keystore = Path.of(requireValue(args, ++i, arg));
                case "--keystore-type" -> dscOpts.keystoreType = requireValue(args, ++i, arg);
                case "--keystore-password", "--pin" -> dscOpts.storePassword = requireValue(args, ++i, arg).toCharArray();
                case "--windows-my" -> dscOpts.windowsMy = true;
                case "--pkcs11-config" -> dscOpts.pkcs11Config = Path.of(requireValue(args, ++i, arg));
                case "--pkcs11-library" -> dscOpts.pkcs11Library = Path.of(requireValue(args, ++i, arg));
                case "--slot" -> dscOpts.slot = Integer.parseInt(requireValue(args, ++i, arg));
                case "--slot-index" -> dscOpts.slotIndex = Integer.parseInt(requireValue(args, ++i, arg));
                default -> throw new IllegalArgumentException("Unknown option: " + arg);
            }
        }

        List<DscDescriptor> list;
        if (dscOpts.windowsMy) {
            list = DscLoader.listFromWindowsMy();
        } else if (dscOpts.pkcs11Config != null) {
            list = DscLoader.listFromPkcs11Config(
                    requireExistingFile(dscOpts.pkcs11Config, "PKCS#11 config"),
                    dscOpts.storePassword
            );
        } else if (dscOpts.pkcs11Library != null) {
            list = DscLoader.listFromPkcs11Library(
                    requireExistingFile(dscOpts.pkcs11Library, "PKCS#11 library"),
                    dscOpts.slot,
                    dscOpts.slotIndex,
                    dscOpts.storePassword
            );
        } else if (dscOpts.keystore != null) {
            list = DscLoader.listFromKeyStore(
                    requireExistingFile(dscOpts.keystore, "keystore"),
                    dscOpts.keystoreType,
                    dscOpts.storePassword
            );
        } else {
            throw new IllegalArgumentException(
                    "Specify a DSC source: --windows-my, --keystore <path>, --pkcs11-library <dll>, or --pkcs11-config <cfg>.");
        }

        String output = json
                ? ReportPrinter.toJson(list)
                : ReportPrinter.toHumanReadableDscList(list);
        System.out.println(output);
    }

    private static void runServe(String[] args) throws Exception {
        String host = System.getenv().getOrDefault("HOST", "0.0.0.0");
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        long maxUploadMb = Long.parseLong(System.getenv().getOrDefault("MAX_UPLOAD_MB", "50"));
        boolean airgapped = Boolean.parseBoolean(System.getenv().getOrDefault("AIRGAPPED", "false"));

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                case "--host" -> host = requireValue(args, ++i, arg);
                case "--port", "-p" -> port = Integer.parseInt(requireValue(args, ++i, arg));
                case "--max-upload-mb" -> maxUploadMb = Long.parseLong(requireValue(args, ++i, arg));
                case "--airgapped" -> airgapped = true;
                default -> throw new IllegalArgumentException("Unknown option for 'serve': " + arg);
            }
        }

        PdfRestServer server = new PdfRestServer(host, port, maxUploadMb, airgapped);
        server.start();
        CountDownLatch shutdownLatch = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.stop(1);
            shutdownLatch.countDown();
        }));

        System.out.println("PDF Extractor REST API server listening on http://"
                + host + ":" + server.getPort()
                + " (max upload: " + maxUploadMb + " MB, airgapped: " + airgapped + ")");
        System.out.println("Web UI: http://localhost:" + server.getPort() + "/ui");
        System.out.println("Endpoints: GET /health, POST /api/v1/pdf/inspect, POST /api/v1/pdf/fill, "
                + "POST /api/v1/pdf/sign, POST /api/v1/dsc/list");
        shutdownLatch.await();
    }

    private static DscCredentials loadDsc(DscOptions opts) throws Exception {
        if (opts.windowsMy) {
            return DscLoader.loadFromWindowsMy(opts.alias);
        }
        if (opts.pkcs11Config != null) {
            return DscLoader.loadFromPkcs11Config(
                    requireExistingFile(opts.pkcs11Config, "PKCS#11 config"),
                    opts.storePassword,
                    opts.alias
            );
        }
        if (opts.pkcs11Library != null) {
            return DscLoader.loadFromPkcs11Library(
                    requireExistingFile(opts.pkcs11Library, "PKCS#11 library"),
                    opts.slot,
                    opts.slotIndex,
                    opts.storePassword,
                    opts.alias
            );
        }
        if (opts.certPem != null || opts.keyPem != null) {
            return DscLoader.loadFromPem(
                    requireExistingFile(opts.certPem, "certificate PEM"),
                    requireExistingFile(opts.keyPem, "private key PEM"),
                    opts.keyPassword
            );
        }
        if (opts.keystore != null) {
            return DscLoader.loadFromKeyStore(
                    requireExistingFile(opts.keystore, "keystore"),
                    opts.keystoreType,
                    opts.storePassword,
                    opts.alias,
                    opts.keyPassword
            );
        }
        throw new IllegalArgumentException(
                "No DSC source provided. Use --keystore <pfx/p12/jks>, --windows-my, --pkcs11-library <dll>, --pkcs11-config <cfg>, or --cert/--key.");
    }

    private static Map<String, String> mergeFields(Path fieldsJsonPath, Map<String, String> cliFields)
            throws IOException {
        Map<String, String> merged = new LinkedHashMap<>();
        if (fieldsJsonPath != null) {
            Path validated = requireExistingFile(fieldsJsonPath, "fields JSON file");
            String rawJson = Files.readString(validated, StandardCharsets.UTF_8);
            Map<String, Object> parsed = GSON.fromJson(rawJson, MAP_TYPE);
            if (parsed != null) {
                for (Map.Entry<String, Object> e : parsed.entrySet()) {
                    Object v = e.getValue();
                    if (v == null) {
                        merged.put(e.getKey(), "");
                    } else if (v instanceof List<?> list) {
                        merged.put(e.getKey(), list.stream().map(String::valueOf).collect(Collectors.joining(", ")));
                    } else {
                        merged.put(e.getKey(), String.valueOf(v));
                    }
                }
            }
        }
        merged.putAll(cliFields);
        return merged;
    }

    private static void parseFieldAssignment(String expr, Map<String, String> target) {
        int eq = expr.indexOf('=');
        if (eq <= 0) {
            throw new IllegalArgumentException("Invalid --field format '" + expr + "'. Expected name=value.");
        }
        String name = expr.substring(0, eq).trim();
        String value = expr.substring(eq + 1);
        target.put(name, value);
    }

    private static float[] parseRect(String raw) {
        String[] parts = raw.split(",");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid --sig-rect '" + raw + "'. Expected x,y,width,height.");
        }
        return new float[]{
                Float.parseFloat(parts[0].trim()),
                Float.parseFloat(parts[1].trim()),
                Float.parseFloat(parts[2].trim()),
                Float.parseFloat(parts[3].trim())
        };
    }

    private static void emitOutput(String content, Path outPath, String label) throws IOException {
        if (outPath != null) {
            if (outPath.getParent() != null) {
                Files.createDirectories(outPath.getParent());
            }
            Files.writeString(outPath, content, StandardCharsets.UTF_8);
            System.out.println(label + " written to: " + outPath.toAbsolutePath());
        } else {
            System.out.println(content);
        }
    }

    private static Path requireExistingFile(Path path, String description) {
        if (path == null) {
            throw new IllegalArgumentException("Missing " + description + " path.");
        }
        if (!Files.isRegularFile(path)) {
            throw new IllegalArgumentException(description + " does not exist: " + path.toAbsolutePath());
        }
        return path;
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return args[index];
    }

    private static String[] sliceArgs(String[] args, int start) {
        String[] sliced = new String[args.length - start];
        System.arraycopy(args, start, sliced, 0, sliced.length);
        return sliced;
    }

    private static void printUsage() {
        System.out.println("""
                PDF Info Extractor - Inspect, fill form fields, and append DSC digital signatures.

                Commands:
                  inspect <pdf> [options]        Extract fields, signature blocks, and signature details (default)
                  fill <pdf> --out <out.pdf>     Fill AcroForm field values in a PDF
                  sign <pdf> --out <out.pdf>     Append a digital signature using a DSC (also fills fields if given)
                  fill-and-sign <pdf> ...        Alias for 'sign' with form field filling
                  list-dsc [DSC options]         List certificates available in a DSC keystore or token
                  serve [server options]         Start HTTP REST API server (multipart & JSON)

                Server Options (for 'serve'):
                  --host <address>               Bind host (default: 0.0.0.0 or HOST env)
                  -p, --port <port>              Listen port (default: 8080 or PORT env)
                  --max-upload-mb <mb>           Max request body size in MB (default: 50 or MAX_UPLOAD_MB env)
                  --airgapped                    Block outbound network calls (e.g. external TSA URLs)

                Inspect Options:
                  -f, --file <path>              Path to the PDF file
                  --json                         Output structured JSON instead of text report
                  -p, --password <pwd>           Password for encrypted PDFs
                  -o, --out <path>               Write output to a file

                Form Fill Options (for 'fill' and 'sign'):
                  --field <name=value>           Set a form field value (repeatable)
                  --fields-json <file.json>      JSON object mapping field names to values
                  --flatten                      Flatten form fields ('fill' on unsigned PDFs only)
                  --incremental                  Force incremental save on 'fill'
                  --ignore-missing               Skip field names not found in the PDF

                DSC Source Options (for 'sign' and 'list-dsc'):
                  --keystore <path>              PKCS#12 (.pfx/.p12) or JKS (.jks) keystore path
                  --keystore-type <type>         PKCS12 or JKS (auto-detected from extension if omitted)
                  --keystore-password, --pin <p> Keystore or USB token PIN/password
                  --key-password <pwd>           Private key password (defaults to keystore password)
                  --alias <alias>                Certificate alias (auto-selected if unambiguous)
                  --windows-my                   Use Windows Personal Certificate Store (SunMSCAPI)
                  --pkcs11-library <dll-path>    PKCS#11 hardware token driver DLL/SO
                  --pkcs11-config <cfg-path>     SunPKCS11 configuration file
                  --slot <id> / --slot-index <n> PKCS#11 slot ID or index
                  --cert <cert.pem> --key <k.pem> PEM certificate chain and private key

                Signature Options (for 'sign'):
                  --sig-field <name>             Existing unsigned signature block or new field name
                  --sig-page <1-based>           Page number for a new signature block (default: 1)
                  --sig-rect <x,y,w,h>           Bounding box in points (renders visible signature)
                  --visible / --invisible        Force visible or invisible signature rendering
                  --signer-name <name>           Signer display name (defaults to certificate CN)
                  --reason <text>                Signing reason
                  --location <text>              Signing location
                  --contact <text>               Signer contact info
                  --subfilter <name>             adbe.pkcs7.detached (default) or ETSI.CAdES.detached
                  --certify <1|2|3>              Optional DocMDP certification level (1, 2, or 3)
                  --tsa-url <url>                Optional RFC 3161 Timestamp Authority URL
                  --json                         Output result as JSON
                """);
    }

    private static final class DscOptions {
        Path keystore;
        String keystoreType;
        char[] storePassword;
        char[] keyPassword;
        String alias;
        boolean windowsMy;
        Path pkcs11Config;
        Path pkcs11Library;
        Integer slot;
        Integer slotIndex;
        Path certPem;
        Path keyPem;
    }
}
