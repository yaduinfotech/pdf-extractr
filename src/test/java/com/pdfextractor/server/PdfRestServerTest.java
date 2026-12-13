package com.pdfextractor.server;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.pdfextractor.util.TestPdfGenerator;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.*;

public class PdfRestServerTest {

    @Rule
    public TemporaryFolder tempDir = new TemporaryFolder();

    private PdfRestServer server;
    private HttpClient client;
    private String baseUrl;

    @Before
    public void setUp() throws Exception {
        server = new PdfRestServer("127.0.0.1", 0, 20);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getPort();
        client = HttpClient.newHttpClient();
    }

    @After
    public void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    public void healthAndInspectMultipartEndpoint() throws Exception {
        HttpResponse<String> healthResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/health")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, healthResp.statusCode());
        assertTrue(healthResp.body().contains("\"status\": \"ok\""));

        HttpResponse<String> uiResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/ui")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, uiResp.statusCode());
        assertTrue(uiResp.body().contains("PDF Inspector, Form Filler"));

        Path signedPdf = tempDir.newFile("sample.pdf").toPath();
        TestPdfGenerator.createSampleFormAndSignedPdf(signedPdf);

        MultipartBody body = new MultipartBody()
                .addFile("file", "sample.pdf", "application/pdf", Files.readAllBytes(signedPdf));

        HttpResponse<String> inspectResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/pdf/inspect"))
                        .header("Content-Type", "multipart/form-data; boundary=" + body.boundary)
                        .POST(HttpRequest.BodyPublishers.ofByteArray(body.toBytes()))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, inspectResp.statusCode());
        JsonObject json = new Gson().fromJson(inspectResp.body(), JsonObject.class);
        assertEquals(4, json.getAsJsonArray("formFields").size());
        JsonArray blocks = json.getAsJsonArray("signatureBlocks");
        assertEquals(2, blocks.size());
        assertTrue(blocks.get(0).getAsJsonObject().getAsJsonObject("signatureDetails").get("signatureValid").getAsBoolean());
    }

    @Test
    public void fillSignAndAppendMultipleSignaturesViaRestApi() throws Exception {
        Path blankPdf = tempDir.newFile("blank.pdf").toPath();
        TestPdfGenerator.createBlankFormPdf(blankPdf);
        byte[] blankBytes = Files.readAllBytes(blankPdf);

        Path alicePfx = tempDir.newFile("alice.pfx").toPath();
        TestPdfGenerator.createPkcs12Dsc(alicePfx, "alicepwd", "alice-alias", "Alice Rest");
        byte[] alicePfxBytes = Files.readAllBytes(alicePfx);

        Path bobPfx = tempDir.newFile("bob.pfx").toPath();
        TestPdfGenerator.createPkcs12Dsc(bobPfx, "bobpwd", "bob-alias", "Bob Rest");
        byte[] bobPfxBytes = Files.readAllBytes(bobPfx);

        // 1. List DSCs via multipart upload
        MultipartBody dscBody = new MultipartBody()
                .addFile("keystore", "alice.pfx", "application/x-pkcs12", alicePfxBytes)
                .addText("keystorePassword", "alicepwd");
        HttpResponse<String> dscResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/dsc/list"))
                        .header("Content-Type", "multipart/form-data; boundary=" + dscBody.boundary)
                        .POST(HttpRequest.BodyPublishers.ofByteArray(dscBody.toBytes()))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, dscResp.statusCode());
        assertTrue(dscResp.body().contains("\"commonName\": \"Alice Rest\""));

        // 2. Fill form fields via multipart upload -> download filled PDF bytes
        MultipartBody fillBody = new MultipartBody()
                .addFile("file", "blank.pdf", "application/pdf", blankBytes)
                .addText("fields", "{\"fullName\":\"Rasu API\",\"termsAccepted\":\"true\"}")
                .addText("field.country", "Germany");
        HttpResponse<byte[]> fillResp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/pdf/fill"))
                        .header("Content-Type", "multipart/form-data; boundary=" + fillBody.boundary)
                        .POST(HttpRequest.BodyPublishers.ofByteArray(fillBody.toBytes()))
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, fillResp.statusCode());
        assertTrue(fillResp.headers().firstValue("Content-Type").orElse("").contains("application/pdf"));
        byte[] filledBytes = fillResp.body();

        // 3. Sign filled PDF via multipart upload (filling preferredContact at the same time)
        MultipartBody sign1Body = new MultipartBody()
                .addFile("file", "filled.pdf", "application/pdf", filledBytes)
                .addFile("keystore", "alice.pfx", "application/x-pkcs12", alicePfxBytes)
                .addText("keystorePassword", "alicepwd")
                .addText("field.preferredContact", "Phone")
                .addText("sigField", "applicantSignature")
                .addText("sigPage", "1")
                .addText("sigRect", "50,420,220,60")
                .addText("reason", "REST API Approval")
                .addText("subFilter", "ETSI.CAdES.detached");
        HttpResponse<byte[]> sign1Resp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/pdf/sign"))
                        .header("Content-Type", "multipart/form-data; boundary=" + sign1Body.boundary)
                        .POST(HttpRequest.BodyPublishers.ofByteArray(sign1Body.toBytes()))
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, sign1Resp.statusCode());
        assertEquals("1", sign1Resp.headers().firstValue("X-Signatures-After").orElse(""));
        byte[] signedOnceBytes = sign1Resp.body();

        // 4. Append 2nd signature via application/json (Base64 PDF + Base64 keystore)
        Map<String, Object> sign2Json = new LinkedHashMap<>();
        sign2Json.put("pdfBase64", Base64.getEncoder().encodeToString(signedOnceBytes));
        sign2Json.put("fileName", "signed1.pdf");
        sign2Json.put("keystoreBase64", Base64.getEncoder().encodeToString(bobPfxBytes));
        sign2Json.put("keystorePassword", "bobpwd");
        sign2Json.put("sigField", "witnessSignature");
        sign2Json.put("sigPage", 2);
        sign2Json.put("reason", "REST JSON Countersignature");

        HttpResponse<String> sign2Resp = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/pdf/sign"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(new Gson().toJson(sign2Json)))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, sign2Resp.statusCode());
        JsonObject sign2Obj = new Gson().fromJson(sign2Resp.body(), JsonObject.class);
        assertEquals(2, sign2Obj.getAsJsonObject("result").get("signaturesAfter").getAsInt());
        byte[] signedTwiceBytes = Base64.getDecoder().decode(sign2Obj.get("pdfBase64").getAsString());

        // 5. Inspect final PDF via raw application/pdf POST and verify all fields + BOTH signatures
        HttpResponse<String> finalInspect = client.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/pdf/inspect"))
                        .header("Content-Type", "application/pdf")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(signedTwiceBytes))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, finalInspect.statusCode());
        JsonObject inspected = new Gson().fromJson(finalInspect.body(), JsonObject.class);

        Map<String, String> fieldValues = new LinkedHashMap<>();
        for (var el : inspected.getAsJsonArray("formFields")) {
            JsonObject f = el.getAsJsonObject();
            fieldValues.put(f.get("fullyQualifiedName").getAsString(), f.get("value").getAsString());
        }
        assertEquals("Rasu API", fieldValues.get("fullName"));
        assertEquals("Germany", fieldValues.get("country"));
        assertEquals("Phone", fieldValues.get("preferredContact"));

        JsonArray blocks = inspected.getAsJsonArray("signatureBlocks");
        assertEquals(2, blocks.size());
        for (var el : blocks) {
            JsonObject block = el.getAsJsonObject();
            assertTrue(block.get("signed").getAsBoolean());
            assertTrue(block.getAsJsonObject("signatureDetails").get("signatureValid").getAsBoolean());
        }
    }

    private static final class MultipartBody {
        private final String boundary = "----PdfExtractorBoundary" + System.nanoTime();
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        MultipartBody addText(String name, String value) throws IOException {
            out.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8));
            out.write(("Content-Disposition: form-data; name=\"" + name + "\"\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            out.write(value.getBytes(StandardCharsets.UTF_8));
            out.write("\r\n".getBytes(StandardCharsets.UTF_8));
            return this;
        }

        MultipartBody addFile(String name, String filename, String contentType, byte[] bytes) throws IOException {
            out.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8));
            out.write(("Content-Disposition: form-data; name=\"" + name + "\"; filename=\"" + filename + "\"\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.write(("Content-Type: " + contentType + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            out.write(bytes);
            out.write("\r\n".getBytes(StandardCharsets.UTF_8));
            return this;
        }

        byte[] toBytes() throws IOException {
            ByteArrayOutputStream copy = new ByteArrayOutputStream();
            copy.write(out.toByteArray());
            copy.write(("--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
            return copy.toByteArray();
        }
    }
}
