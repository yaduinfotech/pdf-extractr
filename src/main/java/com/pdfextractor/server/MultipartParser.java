package com.pdfextractor.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Binary-safe RFC 7578 {@code multipart/form-data} parser.
 */
public final class MultipartParser {

    private static final Pattern BOUNDARY_PATTERN =
            Pattern.compile("boundary=(?:\"([^\"]+)\"|([^;\\s]+))", Pattern.CASE_INSENSITIVE);
    private static final Pattern NAME_PATTERN =
            Pattern.compile("\\bname=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILENAME_PATTERN =
            Pattern.compile("\\bfilename=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);

    private MultipartParser() {
    }

    public static ParsedMultipart parse(String contentType, InputStream bodyStream, long maxBytes)
            throws IOException {
        if (contentType == null) {
            throw new IllegalArgumentException("Missing Content-Type header.");
        }
        String boundary = extractBoundary(contentType);
        if (boundary == null || boundary.isEmpty()) {
            throw new IllegalArgumentException("Missing multipart boundary in Content-Type: " + contentType);
        }

        byte[] body = readLimited(bodyStream, maxBytes);
        byte[] delimiter = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
        byte[] headerSep = new byte[]{'\r', '\n', '\r', '\n'};

        Map<String, List<String>> textFields = new LinkedHashMap<>();
        Map<String, FilePart> files = new LinkedHashMap<>();

        int pos = indexOf(body, delimiter, 0);
        if (pos < 0) {
            throw new IllegalArgumentException("Invalid multipart payload: boundary not found.");
        }

        while (pos >= 0) {
            int afterDelimiter = pos + delimiter.length;
            // End boundary "--"
            if (afterDelimiter + 1 < body.length && body[afterDelimiter] == '-' && body[afterDelimiter + 1] == '-') {
                break;
            }
            // Skip CRLF after boundary
            if (afterDelimiter + 1 < body.length && body[afterDelimiter] == '\r' && body[afterDelimiter + 1] == '\n') {
                afterDelimiter += 2;
            } else if (afterDelimiter < body.length && body[afterDelimiter] == '\n') {
                afterDelimiter += 1;
            }

            int headersEnd = indexOf(body, headerSep, afterDelimiter);
            if (headersEnd < 0) {
                break;
            }

            String headersRaw = new String(body, afterDelimiter, headersEnd - afterDelimiter, StandardCharsets.UTF_8);
            int contentStart = headersEnd + headerSep.length;

            int nextDelimiter = indexOf(body, delimiter, contentStart);
            if (nextDelimiter < 0) {
                break;
            }

            // Strip trailing CRLF (or LF) before next boundary
            int contentEnd = nextDelimiter;
            if (contentEnd >= contentStart + 2 && body[contentEnd - 2] == '\r' && body[contentEnd - 1] == '\n') {
                contentEnd -= 2;
            } else if (contentEnd >= contentStart + 1 && body[contentEnd - 1] == '\n') {
                contentEnd -= 1;
            }

            PartMeta meta = parsePartHeaders(headersRaw);
            if (meta.name() != null) {
                byte[] partBytes = Arrays.copyOfRange(body, contentStart, contentEnd);
                if (meta.filename() != null) {
                    files.put(meta.name(), new FilePart(meta.name(), meta.filename(), meta.contentType(), partBytes));
                } else {
                    String value = new String(partBytes, StandardCharsets.UTF_8);
                    textFields.computeIfAbsent(meta.name(), k -> new ArrayList<>()).add(value);
                }
            }

            pos = nextDelimiter;
        }

        return new ParsedMultipart(textFields, files);
    }

    public static byte[] readLimited(InputStream in, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        long total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new PayloadTooLargeException("Request body exceeds maximum allowed size of " + maxBytes + " bytes.");
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }

    private static String extractBoundary(String contentType) {
        Matcher m = BOUNDARY_PATTERN.matcher(contentType);
        if (!m.find()) {
            return null;
        }
        return m.group(1) != null ? m.group(1) : m.group(2);
    }

    private static PartMeta parsePartHeaders(String headersRaw) {
        String name = null;
        String filename = null;
        String partContentType = null;

        for (String line : headersRaw.split("\\r?\\n")) {
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String headerName = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String headerValue = line.substring(colon + 1).trim();
            if ("content-disposition".equals(headerName)) {
                Matcher nm = NAME_PATTERN.matcher(headerValue);
                if (nm.find()) {
                    name = nm.group(1);
                }
                Matcher fn = FILENAME_PATTERN.matcher(headerValue);
                if (fn.find()) {
                    filename = fn.group(1);
                }
            } else if ("content-type".equals(headerName)) {
                partContentType = headerValue;
            }
        }
        return new PartMeta(name, filename, partContentType);
    }

    private static int indexOf(byte[] haystack, byte[] needle, int fromIndex) {
        if (needle.length == 0) {
            return fromIndex;
        }
        outer:
        for (int i = fromIndex; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private record PartMeta(String name, String filename, String contentType) {
    }

    public record FilePart(String fieldName, String fileName, String contentType, byte[] bytes) {
    }

    public record ParsedMultipart(Map<String, List<String>> fields, Map<String, FilePart> files) {

        public String getField(String name) {
            List<String> vals = fields.get(name);
            return (vals == null || vals.isEmpty()) ? null : vals.get(0);
        }

        public FilePart getFile(String name) {
            return files.get(name);
        }
    }

    public static final class PayloadTooLargeException extends IOException {
        public PayloadTooLargeException(String message) {
            super(message);
        }
    }
}
