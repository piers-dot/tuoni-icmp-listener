version = "0.1.0"

plugins {
    java
    id("com.gradleup.shadow") version "9.2.2"
}

repositories {
    mavenCentral()
}

dependencies {
    compileOnly(project(":sdk-stub"))
    compileOnly("org.slf4j:slf4j-api:2.0.9")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.19.0")
}

tasks.test { useJUnitPlatform() }

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

tasks.jar { enabled = false }
tasks.shadowJar { enabled = false }

// ── Listener JAR ───────────────────────────────────────────
val listenerJar by tasks.registering(com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar::class) {
    group = "shadow"
    archiveBaseName.set("piersdot-listener-icmp")
    archiveClassifier.set("")
    from(sourceSets.main.get().output)
    configurations = listOf(project.configurations.runtimeClasspath.get())

    exclude("com/icmpc2/plugin/IcmpCommandPlugin.class")
    exclude("META-INF/services/com.shelldot.tuoni.plugin.sdk.command.CommandPlugin")

    manifest {
        attributes(
            "Plugin-Id" to "piersdot.listener.agent-reverse-icmp",
            "Plugin-Version" to project.version.toString(),
            "Plugin-Provider" to "piersdot",
            "Plugin-Name" to "ICMP Reverse Listener",
            "Plugin-Description" to "ICMP covert channel listener — works with all Tuoni payload types."
        )
    }
}

// ── Commands JAR ───────────────────────────────────────────
val commandJar by tasks.registering(com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar::class) {
    group = "shadow"
    archiveBaseName.set("piersdot-commands-icmp")
    archiveClassifier.set("")
    from(sourceSets.main.get().output)
    configurations = listOf(project.configurations.runtimeClasspath.get())

    include("com/icmpc2/plugin/IcmpCommandPlugin.class")
    include("com/icmpc2/plugin/IcmpCommandPlugin\$*.class")
    include("com/fasterxml/jackson/**")
    include("META-INF/services/com.shelldot.tuoni.plugin.sdk.command.CommandPlugin")

    manifest {
        attributes(
            "Plugin-Id" to "piersdot.commands.icmp",
            "Plugin-Version" to project.version.toString(),
            "Plugin-Provider" to "piersdot",
            "Plugin-Name" to "ICMP Commands",
            "Plugin-Description" to "Sleep commands for ICMP agents."
        )
    }
}

tasks.assemble { dependsOn(listenerJar, commandJar) }
