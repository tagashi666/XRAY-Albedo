plugins {
    id("com.android.application")
}

android {
    namespace = "org.xrayrust.devicehost"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.xrayrust.devicehost"
        minSdk = 24
        // A local phone kit may contain only the arm64 library. Avoid IDE
        // injected ABI options, which also mark the APK as testOnly.
        if (providers.gradleProperty("albedoArm64Only").orNull == "true") {
            ndk { abiFilters += "arm64-v8a" }
        }
        targetSdk = 35
        manifestPlaceholders["deviceProbePackage"] = "org.xrayrust.deviceprobe"
        manifestPlaceholders["hostLabel"] = "Xray Device Gate"
        versionCode = 1
        versionName = if (providers.gradleProperty("deviceGateApplicationIdSuffix").orNull == ".manual") {
            "0.13.0-manual"
        } else {
            "0.5.0-device-gate"
        }
    }

    buildTypes {
        getByName("debug") {
            // Isolate physical campaigns from an existing device profile store.
            providers.gradleProperty("deviceGateApplicationIdSuffix").orNull?.let { suffix ->
                require(Regex("\\.[a-z][a-z0-9_]*").matches(suffix)) {
                    "deviceGateApplicationIdSuffix must be one lowercase package component"
                }
                applicationIdSuffix = suffix
                manifestPlaceholders["deviceProbePackage"] = "org.xrayrust.deviceprobe$suffix"
                if (suffix == ".manual") {
                    manifestPlaceholders["hostLabel"] = "XRAY Albedo"
                    // Sign with the disposable CI debug certificate, without
                    // granting adb run-as access to the profile store.
                    isDebuggable = false
                    signingConfig = signingConfigs.getByName("debug")
                }
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_1_8)
    }
}

dependencies {
    implementation(project(":xraymobile"))
    testImplementation("junit:junit:4.13.2")
}
