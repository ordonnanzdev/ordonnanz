plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "dev.ordonnanz.mobile"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.ordonnanz.mobile"
        minSdk = 26
        targetSdk = 35
        versionCode = providers.environmentVariable("ORDONNANZ_ANDROID_VERSION_CODE").orNull?.toInt() ?: 1
        versionName = providers.environmentVariable("ORDONNANZ_ANDROID_VERSION").orNull ?: "0.1.0"
        val updateFeed = providers.environmentVariable("ORDONNANZ_UPDATE_FEED").orNull
            ?.takeIf { it.isNotBlank() } ?: "https://ordonnanzdev.github.io/download"
        val updatePublicKey = providers.environmentVariable("ORDONNANZ_UPDATE_PUBLIC_KEY").orNull.orEmpty()
        for ((name, value) in mapOf(
            "ORDONNANZ_UPDATE_FEED" to updateFeed,
            "ORDONNANZ_UPDATE_PUBLIC_KEY" to updatePublicKey,
        )) {
            require(value.matches(Regex("[A-Za-z0-9._:/-]*")))
            buildConfigField("String", name, "\"$value\"")
        }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            java.srcDir("../../generated/kotlin")
        }
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")
    testImplementation("org.json:json:20250107")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("net.java.dev.jna:jna:5.15.0@aar")
    testImplementation("junit:junit:4.13.2")
    testImplementation("net.java.dev.jna:jna:5.15.0")
}

tasks.withType<Test>().configureEach {
    // Host JVM binding contract tests load the native library built by `cargo build -p ordonnanz-mobile`.
    systemProperty("jna.library.path", rootProject.file("../../target/debug").absolutePath)
}