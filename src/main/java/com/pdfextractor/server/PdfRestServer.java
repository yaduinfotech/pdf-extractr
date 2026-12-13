package com.pdfextractor.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;
import com.pdfextractor.PdfExtractorService;
import com.pdfextractor.PdfFormFillService;
import com.pdfextractor.PdfSignService;
import com.pdfextractor.crypto.DscCredentials;
import com.pdfextractor.crypto.DscLoader;
import com.pdfextractor.model.DscDescriptor;
import com.pdfextractor.model.FormFillResult;
import com.pdfextractor.model.PdfExtractionResult;
import com.pdfextractor.model.PdfSignResult;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Type;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Embedded HTTP REST API server exposing PDF inspection, form filling,
 * DSC listing, and incremental DSC signing endpoints.
 */
public class PdfRestServer {

    private static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .serializeNulls()
            .create();
    private static final Type GENERIC_MAP_TYPE = new TypeToken<Map<String, Object>>() {
    }.getType();

    private final String host;
    private final int port;
    private final long maxUploadBytes;
    private final boolean airgapped;
    private final PdfExtractorService extractorService;
    private final PdfFormFillService formFillService;
    private final PdfSignService signService;

    private HttpServer server;
    private ExecutorService executor;

    public PdfRestServer(String host, int port, long maxUploadMb) {
        this(host, port, maxUploadMb, false);
    }

    public PdfRestServer(String host, int port, long maxUploadMb, boolean airgapped) {
        this.host = (host == null || host.isBlank()) ? "0.0.0.0" : host;
        this.port = port;
        this.maxUploadBytes = Math.max(1L, maxUploadMb) * 1024L * 1024L;
        this.airgapped = airgapped;
        this.extractorService = new PdfExtractorService();
        this.formFillService = new PdfFormFillService();
        this.signService = new PdfSignService(this.formFillService);
    }

    public void start() throws IOException {
        this.server = HttpServer.create(new InetSocketAddress(host, port), 0);
        int threads = Math.max(4, Runtime.getRuntime().availableProcessors() * 2);
        this.executor = Executors.newFixedThreadPool(threads);
        this.server.setExecutor(this.executor);

        this.server.createContext("/", exchange -> handleSafely(exchange, this::handleRoot));
        this.server.createContext("/ui", exchange -> handleSafely(exchange, this::handleUi));
        this.server.createContext("/health", exchange -> handleSafely(exchange, this::handleHealth));
        this.server.createContext("/api/v1/pdf/inspect", exchange -> handleSafely(exchange, this::handleInspect));
        this.server.createContext("/api/v1/pdf/fill", exchange -> handleSafely(exchange, this::handleFill));
        this.server.createContext("/api/v1/pdf/sign", exchange -> handleSafely(exchange, this::handleSign));
        this.server.createContext("/api/v1/pdf/fill-and-sign", exchange -> handleSafely(exchange, this::handleSign));
        this.server.createContext("/api/v1/dsc/list", exchange -> handleSafely(exchange, this::handleListDsc));

        this.server.start();
    }

    public void stop(int delaySeconds) {
        if (this.server != null) {
            this.server.stop(delaySeconds);
        }
        if (this.executor != null) {
            this.executor.shutdownNow();
        }
    }

    public int getPort() {
        return server != null ? server.getAddress().getPort() : port;
    }

    private void handleSafely(HttpExchange exchange, ExchangeHandler handler) throws IOException {
        addCorsHeaders(exchange.getResponseHeaders());
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }
        try {
            handler.handle(exchange);
        } catch (MultipartParser.PayloadTooLargeException e) {
            sendError(exchange, 413, e.getMessage());
        } catch (IllegalArgumentException e) {
            sendError(exchange, 400, e.getMessage());
        } catch (IllegalStateException e) {
            sendError(exchange, 409, e.getMessage());
        } catch (Exception e) {
            sendError(exchange, 500, e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
        } finally {
            exchange.close();
        }
    }

    private void handleRoot(HttpExchange exchange) throws IOException {
        if (!"/".equals(exchange.getRequestURI().getPath())) {
            sendError(exchange, 404, "Endpoint not found: " + exchange.getRequestURI().getPath());
            return;
        }
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("service", "pdf-info-extractor");
        info.put("version", "1.0.0");
        info.put("airgapped", airgapped);
        info.put("ui", "/ui");
        info.put("maxUploadBytes", maxUploadBytes);
        info.put("endpoints", List.of(
                "GET /ui (offline web interface)",
                "GET /health",
                "POST /api/v1/pdf/inspect (multipart/form-data | application/pdf | application/json)",
                "POST /api/v1/pdf/fill (multipart/form-data | application/json)",
                "POST /api/v1/pdf/sign (multipart/form-data | application/json)",
                "POST /api/v1/pdf/fill-and-sign (multipart/form-data | application/json)",
                "POST /api/v1/dsc/list (multipart/form-data | application/json)"
        ));
        sendJson(exchange, 200, info);
    }

    private void handleUi(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendError(exchange, 405, "Method not allowed. Use GET.");
            return;
        }
        try (InputStream is = PdfRestServer.class.getResourceAsStream("/web/index.html")) {
            if (is == null) {
                sendError(exchange, 404, "Web UI resource not packaged.");
                return;
            }
            sendBytes(exchange, 200, "text/html; charset=utf-8", is.readAllBytes());
        }
    }

    private void handleHealth(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendError(exchange, 405, "Method not allowed. Use GET.");
            return;
        }
        sendJson(exchange, 200, Map.of("status", "ok", "service", "pdf-info-extractor", "version", "1.0.0"));
    }

    private void handleInspect(HttpExchange exchange) throws Exception {
        requireMethod(exchange, "POST");
        Path workDir = Files.createTempDirectory("pdf-api-inspect-");
        try {
            String contentType = getHeader(exchange, "Content-Type");
            String password = queryParam(exchange, "password");
            byte[] pdfBytes;
            String fileName = "document.pdf";

            if (isMultipart(contentType)) {
                MultipartParser.ParsedMultipart mp =
                        MultipartParser.parse(contentType, exchange.getRequestBody(), maxUploadBytes);
                MultipartParser.FilePart filePart = requireFilePart(mp, "file");
                pdfBytes = filePart.bytes();
                if (filePart.fileName() != null && !filePart.fileName().isBlank()) {
                    fileName = sanitizeFileName(filePart.fileName());
                }
                if (mp.getField("password") != null) {
                    password = mp.getField("password");
                }
            } else if (isJson(contentType)) {
                Map<String, Object> body = readJsonMap(exchange);
                pdfBytes = decodeBase64Field(body, "pdfBase64", "Missing pdfBase64 field.");
                String reqName = stringVal(body.get("fileName"));
                if (reqName != null && !reqName.isBlank()) {
                    fileName = sanitizeFileName(reqName);
                }
                if (body.containsKey("password")) {
                    password = stringVal(body.get("password"));
                }
            } else {
                pdfBytes = MultipartParser.readLimited(exchange.getRequestBody(), maxUploadBytes);
                if (pdfBytes.length == 0) {
                    throw new IllegalArgumentException("Empty request body; upload a PDF file or JSON payload.");
                }
            }

            Path pdfPath = workDir.resolve(fileName);
            Files.write(pdfPath, pdfBytes);
            PdfExtractionResult result = extractorService.extract(pdfPath, emptyToNull(password));
            sendJson(exchange, 200, result);
        } finally {
            deleteRecursively(workDir);
        }
    }

    private void handleFill(HttpExchange exchange) throws Exception {
        requireMethod(exchange, "POST");
        Path workDir = Files.createTempDirectory("pdf-api-fill-");
        try {
            String contentType = getHeader(exchange, "Content-Type");
            byte[] pdfBytes;
            String fileName = "document.pdf";
            String password = null;
            boolean flatten = false;
            boolean incremental = false;
            boolean ignoreMissing = false;
            boolean jsonResponse;
            Map<String, String> fields;

            if (isMultipart(contentType)) {
                MultipartParser.ParsedMultipart mp =
                        MultipartParser.parse(contentType, exchange.getRequestBody(), maxUploadBytes);
                MultipartParser.FilePart filePart = requireFilePart(mp, "file");
                pdfBytes = filePart.bytes();
                if (filePart.fileName() != null && !filePart.fileName().isBlank()) {
                    fileName = sanitizeFileName(filePart.fileName());
                }
                password = emptyToNull(mp.getField("password"));
                flatten = parseBool(mp.getField("flatten"), false);
                incremental = parseBool(mp.getField("incremental"), false);
                ignoreMissing = parseBool(mp.getField("ignoreMissing"), false);
                jsonResponse = "json".equalsIgnoreCase(mp.getField("responseType"));
                fields = extractFieldsFromMultipart(mp);
            } else if (isJson(contentType)) {
                Map<String, Object> body = readJsonMap(exchange);
                pdfBytes = decodeBase64Field(body, "pdfBase64", "Missing pdfBase64 field.");
                String reqName = stringVal(body.get("fileName"));
                if (reqName != null && !reqName.isBlank()) {
                    fileName = sanitizeFileName(reqName);
                }
                password = emptyToNull(stringVal(body.get("password")));
                flatten = parseBool(stringVal(body.get("flatten")), false);
                incremental = parseBool(stringVal(body.get("incremental")), false);
                ignoreMissing = parseBool(stringVal(body.get("ignoreMissing")), false);
                jsonResponse = true;
                fields = extractStringMap(body.get("fields"));
            } else {
                throw new IllegalArgumentException(
                        "Unsupported Content-Type for /fill. Use multipart/form-data or application/json.");
            }

            if (fields.isEmpty()) {
                throw new IllegalArgumentException(
                        "No form fields provided. Supply 'fields' JSON or 'field.<name>' parameters.");
            }

            Path inputPdf = workDir.resolve(fileName);
            Path outputPdf = workDir.resolve("filled-" + fileName);
            Files.write(inputPdf, pdfBytes);

            FormFillResult result = formFillService.fill(
                    inputPdf, outputPdf, fields, password, flatten, ignoreMissing, incremental
            );
            byte[] outBytes = Files.readAllBytes(outputPdf);

            if (jsonResponse) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("result", result);
                payload.put("pdfBase64", Base64.getEncoder().encodeToString(outBytes));
                sendJson(exchange, 200, payload);
            } else {
                Headers headers = exchange.getResponseHeaders();
                headers.set("Content-Disposition", "attachment; filename=\"filled-" + fileName + "\"");
                headers.set("X-Updated-Fields-Count", String.valueOf(result.updatedFields().size()));
                headers.set("X-Incremental-Save", String.valueOf(result.incrementalSave()));
                sendBytes(exchange, 200, "application/pdf", outBytes);
            }
        } finally {
            deleteRecursively(workDir);
        }
    }

    private void handleSign(HttpExchange exchange) throws Exception {
        requireMethod(exchange, "POST");
        Path workDir = Files.createTempDirectory("pdf-api-sign-");
        try {
            String contentType = getHeader(exchange, "Content-Type");
            byte[] pdfBytes;
            String fileName = "document.pdf";
            String password = null;
            Map<String, String> fieldsToFill;
            boolean ignoreMissing;
            boolean jsonResponse;

            DscCredentials dsc;
            String sigField;
            int sigPage;
            float[] sigRect;
            boolean visible;
            String signerName;
            String reason;
            String location;
            String contactInfo;
            String subFilter;
            Integer certifyPermission;
            String tsaUrl;

            if (isMultipart(contentType)) {
                MultipartParser.ParsedMultipart mp =
                        MultipartParser.parse(contentType, exchange.getRequestBody(), maxUploadBytes);
                MultipartParser.FilePart filePart = requireFilePart(mp, "file");
                pdfBytes = filePart.bytes();
                if (filePart.fileName() != null && !filePart.fileName().isBlank()) {
                    fileName = sanitizeFileName(filePart.fileName());
                }

                Map<String, Object> opts = parseOptionalJsonObject(mp.getField("options"));
                password = emptyToNull(firstNonNull(mp.getField("password"), stringVal(opts.get("password"))));
                fieldsToFill = extractFieldsFromMultipart(mp);
                if (opts.containsKey("fields")) {
                    Map<String, String> optFields = extractStringMap(opts.get("fields"));
                    optFields.putAll(fieldsToFill);
                    fieldsToFill = optFields;
                }
                ignoreMissing = parseBool(
                        firstNonNull(mp.getField("ignoreMissing"), stringVal(opts.get("ignoreMissing"))), false);
                jsonResponse = "json".equalsIgnoreCase(
                        firstNonNull(mp.getField("responseType"), stringVal(opts.get("responseType"))));

                dsc = loadDscFromMultipart(mp, opts, workDir);

                sigField = emptyToNull(firstNonNull(mp.getField("sigField"), stringVal(opts.get("sigField"))));
                sigPage = parseInt(firstNonNull(mp.getField("sigPage"), stringVal(opts.get("sigPage"))), 1);
                sigRect = parseRectObject(firstNonNullObj(mp.getField("sigRect"), opts.get("sigRect")));
                String visibleRaw = firstNonNull(mp.getField("visible"), stringVal(opts.get("visible")));
                visible = visibleRaw != null
                        ? parseBool(visibleRaw, false)
                        : (sigRect != null || sigField != null);
                signerName = emptyToNull(firstNonNull(mp.getField("signerName"), stringVal(opts.get("signerName"))));
                reason = emptyToNull(firstNonNull(mp.getField("reason"), stringVal(opts.get("reason"))));
                location = emptyToNull(firstNonNull(mp.getField("location"), stringVal(opts.get("location"))));
                contactInfo = emptyToNull(firstNonNull(mp.getField("contactInfo"), stringVal(opts.get("contactInfo"))));
                subFilter = emptyToNull(firstNonNull(mp.getField("subFilter"), stringVal(opts.get("subFilter"))));
                String certifyRaw = firstNonNull(mp.getField("certifyPermission"), stringVal(opts.get("certifyPermission")));
                certifyPermission = certifyRaw != null && !certifyRaw.isBlank() ? parseInt(certifyRaw, 0) : null;
                tsaUrl = emptyToNull(firstNonNull(mp.getField("tsaUrl"), stringVal(opts.get("tsaUrl"))));
            } else if (isJson(contentType)) {
                Map<String, Object> body = readJsonMap(exchange);
                pdfBytes = decodeBase64Field(body, "pdfBase64", "Missing pdfBase64 field.");
                String reqName = stringVal(body.get("fileName"));
                if (reqName != null && !reqName.isBlank()) {
                    fileName = sanitizeFileName(reqName);
                }
                password = emptyToNull(stringVal(body.get("password")));
                fieldsToFill = extractStringMap(body.get("fields"));
                ignoreMissing = parseBool(stringVal(body.get("ignoreMissing")), false);
                jsonResponse = true;

                dsc = loadDscFromJson(body, workDir);

                sigField = emptyToNull(stringVal(body.get("sigField")));
                sigPage = parseInt(stringVal(body.get("sigPage")), 1);
                sigRect = parseRectObject(body.get("sigRect"));
                visible = body.containsKey("visible")
                        ? parseBool(stringVal(body.get("visible")), false)
                        : (sigRect != null || sigField != null);
                signerName = emptyToNull(stringVal(body.get("signerName")));
                reason = emptyToNull(stringVal(body.get("reason")));
                location = emptyToNull(stringVal(body.get("location")));
                contactInfo = emptyToNull(stringVal(body.get("contactInfo")));
                subFilter = emptyToNull(stringVal(body.get("subFilter")));
                String certifyRaw = stringVal(body.get("certifyPermission"));
                certifyPermission = certifyRaw != null && !certifyRaw.isBlank() ? parseInt(certifyRaw, 0) : null;
                tsaUrl = emptyToNull(stringVal(body.get("tsaUrl")));
            } else {
                throw new IllegalArgumentException(
                        "Unsupported Content-Type for /sign. Use multipart/form-data or application/json.");
            }

            if (airgapped && tsaUrl != null && !tsaUrl.isBlank()) {
                throw new IllegalArgumentException(
                        "Outbound TSA timestamp requests are disabled in --airgapped mode.");
            }

            Path inputPdf = workDir.resolve(fileName);
            Path outputPdf = workDir.resolve("signed-" + fileName);
            Files.write(inputPdf, pdfBytes);

            PdfSignResult result = signService.signAndAppend(new PdfSignService.PdfSignRequest(
                    inputPdf,
                    outputPdf,
                    password,
                    dsc,
                    sigField,
                    sigPage,
                    sigRect,
                    visible,
                    signerName,
                    reason,
                    location,
                    contactInfo,
                    subFilter,
                    certifyPermission,
                    tsaUrl,
                    fieldsToFill,
                    ignoreMissing
            ));

            byte[] outBytes = Files.readAllBytes(outputPdf);
            if (jsonResponse) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("result", result);
                payload.put("pdfBase64", Base64.getEncoder().encodeToString(outBytes));
                sendJson(exchange, 200, payload);
            } else {
                Headers headers = exchange.getResponseHeaders();
                headers.set("Content-Disposition", "attachment; filename=\"signed-" + fileName + "\"");
                headers.set("X-Signature-Field", result.signatureFieldName());
                headers.set("X-Signatures-Before", String.valueOf(result.signaturesBefore()));
                headers.set("X-Signatures-After", String.valueOf(result.signaturesAfter()));
                sendBytes(exchange, 200, "application/pdf", outBytes);
            }
        } finally {
            deleteRecursively(workDir);
        }
    }

    private void handleListDsc(HttpExchange exchange) throws Exception {
        requireMethod(exchange, "POST");
        Path workDir = Files.createTempDirectory("pdf-api-dsc-");
        try {
            String contentType = getHeader(exchange, "Content-Type");
            List<DscDescriptor> descriptors;

            if (isMultipart(contentType)) {
                MultipartParser.ParsedMultipart mp =
                        MultipartParser.parse(contentType, exchange.getRequestBody(), maxUploadBytes);
                String mode = emptyToNull(mp.getField("dscMode"));
                String pin = firstNonNull(mp.getField("keystorePassword"), mp.getField("pin"));
                char[] pinChars = pin != null ? pin.toCharArray() : null;
                if ("windows-my".equalsIgnoreCase(mode)) {
                    descriptors = DscLoader.listFromWindowsMy();
                } else if ("pkcs11".equalsIgnoreCase(mode) || mp.getField("pkcs11Library") != null
                        || mp.getField("pkcs11Config") != null) {
                    String cfg = emptyToNull(mp.getField("pkcs11Config"));
                    String lib = emptyToNull(mp.getField("pkcs11Library"));
                    if (cfg != null) {
                        descriptors = DscLoader.listFromPkcs11Config(Path.of(cfg), pinChars);
                    } else if (lib != null) {
                        Integer slot = parseNullableInt(mp.getField("slot"));
                        Integer slotIndex = parseNullableInt(mp.getField("slotIndex"));
                        descriptors = DscLoader.listFromPkcs11Library(Path.of(lib), slot, slotIndex, pinChars);
                    } else {
                        throw new IllegalArgumentException("PKCS#11 mode requires pkcs11Library or pkcs11Config.");
                    }
                } else {
                    MultipartParser.FilePart ksPart = requireFilePart(mp, "keystore");
                    String ksName = sanitizeFileName(firstNonNull(ksPart.fileName(), "keystore.pfx"));
                    Path ksPath = workDir.resolve(ksName);
                    Files.write(ksPath, ksPart.bytes());
                    descriptors = DscLoader.listFromKeyStore(
                            ksPath, emptyToNull(mp.getField("keystoreType")), pinChars
                    );
                }
            } else if (isJson(contentType)) {
                Map<String, Object> body = readJsonMap(exchange);
                String mode = emptyToNull(stringVal(body.get("dscMode")));
                String pin = firstNonNull(stringVal(body.get("keystorePassword")), stringVal(body.get("pin")));
                char[] pinChars = pin != null ? pin.toCharArray() : null;
                if ("windows-my".equalsIgnoreCase(mode)) {
                    descriptors = DscLoader.listFromWindowsMy();
                } else if ("pkcs11".equalsIgnoreCase(mode) || body.containsKey("pkcs11Library")
                        || body.containsKey("pkcs11Config")) {
                    String cfg = emptyToNull(stringVal(body.get("pkcs11Config")));
                    String lib = emptyToNull(stringVal(body.get("pkcs11Library")));
                    if (cfg != null) {
                        descriptors = DscLoader.listFromPkcs11Config(Path.of(cfg), pinChars);
                    } else if (lib != null) {
                        descriptors = DscLoader.listFromPkcs11Library(
                                Path.of(lib),
                                parseNullableInt(stringVal(body.get("slot"))),
                                parseNullableInt(stringVal(body.get("slotIndex"))),
                                pinChars
                        );
                    } else {
                        throw new IllegalArgumentException("PKCS#11 mode requires pkcs11Library or pkcs11Config.");
                    }
                } else {
                    byte[] ksBytes = decodeBase64Field(body, "keystoreBase64", "Missing keystoreBase64 field.");
                    String ksName = sanitizeFileName(firstNonNull(stringVal(body.get("keystoreFileName")), "keystore.pfx"));
                    Path ksPath = workDir.resolve(ksName);
                    Files.write(ksPath, ksBytes);
                    descriptors = DscLoader.listFromKeyStore(
                            ksPath, emptyToNull(stringVal(body.get("keystoreType"))), pinChars
                    );
                }
            } else {
                throw new IllegalArgumentException(
                        "Unsupported Content-Type for /dsc/list. Use multipart/form-data or application/json.");
            }

            sendJson(exchange, 200, Map.of("certificates", descriptors));
        } finally {
            deleteRecursively(workDir);
        }
    }

    private DscCredentials loadDscFromMultipart(
            MultipartParser.ParsedMultipart mp,
            Map<String, Object> opts,
            Path workDir
    ) throws Exception {
        String mode = emptyToNull(firstNonNull(mp.getField("dscMode"), stringVal(opts.get("dscMode"))));
        String alias = emptyToNull(firstNonNull(mp.getField("alias"), stringVal(opts.get("alias"))));
        String storePwd = firstNonNull(
                firstNonNull(mp.getField("keystorePassword"), mp.getField("pin")),
                firstNonNull(stringVal(opts.get("keystorePassword")), stringVal(opts.get("pin")))
        );
        String keyPwd = firstNonNull(mp.getField("keyPassword"), stringVal(opts.get("keyPassword")));
        char[] storeChars = storePwd != null ? storePwd.toCharArray() : null;
        char[] keyChars = keyPwd != null ? keyPwd.toCharArray() : null;

        if ("windows-my".equalsIgnoreCase(mode)) {
            return DscLoader.loadFromWindowsMy(alias);
        }

        String pkcs11Cfg = emptyToNull(firstNonNull(mp.getField("pkcs11Config"), stringVal(opts.get("pkcs11Config"))));
        String pkcs11Lib = emptyToNull(firstNonNull(mp.getField("pkcs11Library"), stringVal(opts.get("pkcs11Library"))));
        if ("pkcs11".equalsIgnoreCase(mode) || pkcs11Cfg != null || pkcs11Lib != null) {
            if (pkcs11Cfg != null) {
                return DscLoader.loadFromPkcs11Config(Path.of(pkcs11Cfg), storeChars, alias);
            }
            if (pkcs11Lib != null) {
                Integer slot = parseNullableInt(firstNonNull(mp.getField("slot"), stringVal(opts.get("slot"))));
                Integer slotIdx = parseNullableInt(
                        firstNonNull(mp.getField("slotIndex"), stringVal(opts.get("slotIndex"))));
                return DscLoader.loadFromPkcs11Library(Path.of(pkcs11Lib), slot, slotIdx, storeChars, alias);
            }
            throw new IllegalArgumentException("PKCS#11 mode requires pkcs11Library or pkcs11Config.");
        }

        MultipartParser.FilePart certPart = mp.getFile("certPem");
        MultipartParser.FilePart keyPart = mp.getFile("keyPem");
        if (certPart != null && certPart.bytes().length > 0 && keyPart != null && keyPart.bytes().length > 0) {
            Path certPath = workDir.resolve("cert.pem");
            Path keyPath = workDir.resolve("key.pem");
            Files.write(certPath, certPart.bytes());
            Files.write(keyPath, keyPart.bytes());
            return DscLoader.loadFromPem(certPath, keyPath, keyChars);
        }

        MultipartParser.FilePart ksPart = mp.getFile("keystore");
        if (ksPart != null && ksPart.bytes().length > 0) {
            String ksName = sanitizeFileName(firstNonNull(ksPart.fileName(), "keystore.pfx"));
            Path ksPath = workDir.resolve(ksName);
            Files.write(ksPath, ksPart.bytes());
            String ksType = emptyToNull(firstNonNull(mp.getField("keystoreType"), stringVal(opts.get("keystoreType"))));
            return DscLoader.loadFromKeyStore(ksPath, ksType, storeChars, alias, keyChars);
        }

        throw new IllegalArgumentException(
                "Missing DSC credentials. Upload 'keystore' (.pfx/.p12/.jks) or 'certPem'+'keyPem', "
                        + "or specify dscMode=windows-my or pkcs11Library.");
    }

    private DscCredentials loadDscFromJson(Map<String, Object> body, Path workDir) throws Exception {
        String mode = emptyToNull(stringVal(body.get("dscMode")));
        String alias = emptyToNull(stringVal(body.get("alias")));
        String storePwd = firstNonNull(stringVal(body.get("keystorePassword")), stringVal(body.get("pin")));
        String keyPwd = stringVal(body.get("keyPassword"));
        char[] storeChars = storePwd != null ? storePwd.toCharArray() : null;
        char[] keyChars = keyPwd != null ? keyPwd.toCharArray() : null;

        if ("windows-my".equalsIgnoreCase(mode)) {
            return DscLoader.loadFromWindowsMy(alias);
        }
        String pkcs11Cfg = emptyToNull(stringVal(body.get("pkcs11Config")));
        String pkcs11Lib = emptyToNull(stringVal(body.get("pkcs11Library")));
        if ("pkcs11".equalsIgnoreCase(mode) || pkcs11Cfg != null || pkcs11Lib != null) {
            if (pkcs11Cfg != null) {
                return DscLoader.loadFromPkcs11Config(Path.of(pkcs11Cfg), storeChars, alias);
            }
            if (pkcs11Lib != null) {
                return DscLoader.loadFromPkcs11Library(
                        Path.of(pkcs11Lib),
                        parseNullableInt(stringVal(body.get("slot"))),
                        parseNullableInt(stringVal(body.get("slotIndex"))),
                        storeChars,
                        alias
                );
            }
            throw new IllegalArgumentException("PKCS#11 mode requires pkcs11Library or pkcs11Config.");
        }

        String certPem = emptyToNull(stringVal(body.get("certPem")));
        String keyPem = emptyToNull(stringVal(body.get("keyPem")));
        if (certPem != null && keyPem != null) {
            Path certPath = workDir.resolve("cert.pem");
            Path keyPath = workDir.resolve("key.pem");
            Files.writeString(certPath, certPem, StandardCharsets.UTF_8);
            Files.writeString(keyPath, keyPem, StandardCharsets.UTF_8);
            return DscLoader.loadFromPem(certPath, keyPath, keyChars);
        }

        if (body.containsKey("keystoreBase64")) {
            byte[] ksBytes = decodeBase64Field(body, "keystoreBase64", "Missing keystoreBase64.");
            String ksName = sanitizeFileName(firstNonNull(stringVal(body.get("keystoreFileName")), "keystore.pfx"));
            Path ksPath = workDir.resolve(ksName);
            Files.write(ksPath, ksBytes);
            String ksType = emptyToNull(stringVal(body.get("keystoreType")));
            return DscLoader.loadFromKeyStore(ksPath, ksType, storeChars, alias, keyChars);
        }

        throw new IllegalArgumentException(
                "Missing DSC credentials in JSON payload. Provide keystoreBase64, certPem+keyPem, dscMode, or pkcs11Library.");
    }

    private static Map<String, String> extractFieldsFromMultipart(MultipartParser.ParsedMultipart mp) {
        Map<String, String> result = new LinkedHashMap<>();
        String fieldsJson = emptyToNull(mp.getField("fields"));
        if (fieldsJson != null) {
            Map<String, Object> parsed = GSON.fromJson(fieldsJson, GENERIC_MAP_TYPE);
            result.putAll(extractStringMap(parsed));
        }
        for (Map.Entry<String, List<String>> entry : mp.fields().entrySet()) {
            String key = entry.getKey();
            if (key.startsWith("field.") && key.length() > "field.".length()) {
                String fieldName = key.substring("field.".length());
                String val = entry.getValue().isEmpty() ? "" : entry.getValue().get(0);
                result.put(fieldName, val);
            }
        }
        return result;
    }

    private static Map<String, String> extractStringMap(Object rawObj) {
        Map<String, String> out = new LinkedHashMap<>();
        if (!(rawObj instanceof Map<?, ?> rawMap)) {
            return out;
        }
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            String k = String.valueOf(entry.getKey());
            Object v = entry.getValue();
            if (v == null) {
                out.put(k, "");
            } else if (v instanceof List<?> list) {
                out.put(k, list.stream().map(String::valueOf).collect(Collectors.joining(", ")));
            } else {
                out.put(k, String.valueOf(v));
            }
        }
        return out;
    }

    private Map<String, Object> readJsonMap(HttpExchange exchange) throws IOException {
        byte[] raw = MultipartParser.readLimited(exchange.getRequestBody(), maxUploadBytes);
        String text = new String(raw, StandardCharsets.UTF_8);
        Map<String, Object> map = GSON.fromJson(text, GENERIC_MAP_TYPE);
        if (map == null) {
            throw new IllegalArgumentException("Request body must be a JSON object.");
        }
        return map;
    }

    private static Map<String, Object> parseOptionalJsonObject(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        Map<String, Object> parsed = GSON.fromJson(json, GENERIC_MAP_TYPE);
        return parsed != null ? parsed : Map.of();
    }

    private static MultipartParser.FilePart requireFilePart(MultipartParser.ParsedMultipart mp, String name) {
        MultipartParser.FilePart part = mp.getFile(name);
        if (part == null || part.bytes().length == 0) {
            throw new IllegalArgumentException("Missing required file upload part '" + name + "'.");
        }
        return part;
    }

    private static byte[] decodeBase64Field(Map<String, Object> body, String key, String errorMsg) {
        String encoded = emptyToNull(stringVal(body.get(key)));
        if (encoded == null) {
            throw new IllegalArgumentException(errorMsg);
        }
        int comma = encoded.indexOf(',');
        if (encoded.startsWith("data:") && comma > 0) {
            encoded = encoded.substring(comma + 1);
        }
        return Base64.getDecoder().decode(encoded.trim());
    }

    private static float[] parseRectObject(Object raw) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof String s) {
            String trimmed = s.trim();
            if (trimmed.isEmpty()) {
                return null;
            }
            String[] parts = trimmed.split(",");
            if (parts.length != 4) {
                throw new IllegalArgumentException("Invalid sigRect '" + s + "'. Expected x,y,width,height.");
            }
            return new float[]{
                    Float.parseFloat(parts[0].trim()),
                    Float.parseFloat(parts[1].trim()),
                    Float.parseFloat(parts[2].trim()),
                    Float.parseFloat(parts[3].trim())
            };
        }
        if (raw instanceof List<?> list) {
            if (list.size() != 4) {
                throw new IllegalArgumentException("sigRect array must contain exactly 4 numbers [x, y, width, height].");
            }
            return new float[]{
                    Float.parseFloat(String.valueOf(list.get(0))),
                    Float.parseFloat(String.valueOf(list.get(1))),
                    Float.parseFloat(String.valueOf(list.get(2))),
                    Float.parseFloat(String.valueOf(list.get(3)))
            };
        }
        throw new IllegalArgumentException("Unsupported sigRect format.");
    }

    private static void requireMethod(HttpExchange exchange, String method) {
        if (!method.equalsIgnoreCase(exchange.getRequestMethod())) {
            throw new IllegalArgumentException("Unsupported HTTP method " + exchange.getRequestMethod() + ". Use " + method + ".");
        }
    }

    private static void sendJson(HttpExchange exchange, int status, Object payload) throws IOException {
        byte[] bytes = GSON.toJson(payload).getBytes(StandardCharsets.UTF_8);
        sendBytes(exchange, status, "application/json; charset=utf-8", bytes);
    }

    private static void sendError(HttpExchange exchange, int status, String message) throws IOException {
        Map<String, Object> err = new LinkedHashMap<>();
        err.put("status", status);
        err.put("error", message);
        sendJson(exchange, status, err);
    }

    private static void sendBytes(HttpExchange exchange, int status, String contentType, byte[] data)
            throws IOException {
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, data.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(data);
        }
    }

    private static void addCorsHeaders(Headers headers) {
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    }

    private static String getHeader(HttpExchange exchange, String name) {
        List<String> values = exchange.getRequestHeaders().get(name);
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }

    private static String queryParam(HttpExchange exchange, String key) {
        String query = exchange.getRequestURI().getRawQuery();
        if (query == null || query.isBlank()) {
            return null;
        }
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            if (key.equals(URLDecoder.decode(k, StandardCharsets.UTF_8))) {
                String v = eq >= 0 ? pair.substring(eq + 1) : "";
                return URLDecoder.decode(v, StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static boolean isMultipart(String contentType) {
        return contentType != null && contentType.toLowerCase(Locale.ROOT).contains("multipart/form-data");
    }

    private static boolean isJson(String contentType) {
        return contentType != null && contentType.toLowerCase(Locale.ROOT).contains("application/json");
    }

    private static String sanitizeFileName(String raw) {
        String base = Path.of(raw).getFileName().toString().replaceAll("[^A-Za-z0-9._-]", "_");
        return base.isBlank() ? "document.pdf" : base;
    }

    private static void deleteRecursively(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }

    private static String stringVal(Object obj) {
        if (obj == null) {
            return null;
        }
        if (obj instanceof Number n) {
            double d = n.doubleValue();
            if (d == Math.rint(d) && !Double.isInfinite(d)) {
                return String.valueOf(n.longValue());
            }
        }
        return String.valueOf(obj);
    }

    private static boolean parseBool(String raw, boolean defaultVal) {
        if (raw == null || raw.isBlank()) {
            return defaultVal;
        }
        return "true".equalsIgnoreCase(raw.trim()) || "1".equals(raw.trim()) || "yes".equalsIgnoreCase(raw.trim());
    }

    private static int parseInt(String raw, int defaultVal) {
        if (raw == null || raw.isBlank()) {
            return defaultVal;
        }
        return Integer.parseInt(raw.trim());
    }

    private static Integer parseNullableInt(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return Integer.valueOf(raw.trim());
    }

    private static String emptyToNull(String val) {
        return (val == null || val.isBlank()) ? null : val;
    }

    private static String firstNonNull(String a, String b) {
        return (a != null && !a.isBlank()) ? a : b;
    }

    private static Object firstNonNullObj(Object a, Object b) {
        return a != null ? a : b;
    }

    @FunctionalInterface
    private interface ExchangeHandler {
        void handle(HttpExchange exchange) throws Exception;
    }
}
