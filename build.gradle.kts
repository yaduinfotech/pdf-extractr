plugins {
    application
    java
}

group = "com.pdfextractor"
version = "1.0.0"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
    options.encoding = "UTF-8"
}

// 100% offline dependency resolution using vendored JARs in libs/main and libs/test
dependencies {
    implementation(fileTree("libs/main") { include("*.jar") })
    testImplementation(fileTree("libs/test") { include("*.jar") })
}

application {
    mainClass.set("com.pdfextractor.Main")
}

tasks.jar {
    manifest {
        attributes["Main-Class"] = "com.pdfextractor.Main"
    }
}

val fatJar = tasks.register<Jar>("fatJar") {
    group = "build"
    description = "Assembles an executable fat JAR containing all runtime dependencies."
    archiveFileName.set("pdf-info-extractor.jar")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    manifest {
        attributes(
            "Main-Class" to "com.pdfextractor.Main",
            "Multi-Release" to "true"
        )
    }

    from(sourceSets.main.get().output)
    dependsOn(configurations.runtimeClasspath)
    from({
        configurations.runtimeClasspath.get()
            .filter { it.name.endsWith(".jar") }
            .map { zipTree(it) }
    }) {
        exclude(
            "META-INF/*.SF",
            "META-INF/*.DSA",
            "META-INF/*.RSA",
            "META-INF/MANIFEST.MF",
            "**/module-info.class"
        )
    }
}

val onPremiseBundle = tasks.register<Copy>("onPremiseBundle") {
    group = "distribution"
    description = "Assembles a self-contained on-premise standalone package in build/onprem/pdf-info-extractor."
    dependsOn(fatJar)

    into(layout.buildDirectory.dir("onprem/pdf-info-extractor"))
    from(fatJar.flatMap { it.archiveFile })
    from("scripts/onprem")
    val currentJavaHome = file(System.getProperty("java.home"))
    if (currentJavaHome.resolve("bin/java.exe").exists()) {
        from(currentJavaHome) {
            into("jre")
        }
    }
}

tasks.assemble {
    dependsOn(fatJar)
}

tasks.test {
    useJUnit()
    testLogging {
        events("passed", "skipped", "failed")
    }
}
