FROM eclipse-temurin:21-jre-jammy

LABEL org.opencontainers.image.title="pdf-info-extractor" \
      org.opencontainers.image.description="On-premise REST API, Web UI & CLI to inspect PDF forms/signatures, fill AcroForm fields, and append DSC digital signatures" \
      org.opencontainers.image.version="1.0.0"

WORKDIR /app
COPY build/libs/pdf-info-extractor.jar /app/pdf-info-extractor.jar

# Mount PDFs and DSC keystores into /data when running CLI commands
WORKDIR /data

ENV PORT=8080 \
    AIRGAPPED=true

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "/app/pdf-info-extractor.jar"]
CMD ["serve", "--port", "8080"]
