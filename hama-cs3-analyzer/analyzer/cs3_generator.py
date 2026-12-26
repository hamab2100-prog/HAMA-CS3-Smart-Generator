"""Generate a buildable Cloudstream CS3 plugin scaffold plus evidence blueprint."""
from __future__ import annotations
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from analyzer.cs3_blueprint import build_blueprint
from analyzer.cs3_contract import build_integration_contract
from analyzer.cs3_preflight import validate_integration_contract
from analyzer.release_gate import evaluate_release_gate
from analyzer.plugin_architecture import build_plugin_architecture

def _slug(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9]+", "", value)
    return value[:40] or "Generated"

def _kotlin_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _write_text_atomic(destination: Path, content: str) -> None:
    """Write generated files atomically so interrupted generation leaves no partial file."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".hama-tmp-", dir=str(destination.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, destination)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise

def _plugin_files(label: str, slug: str) -> dict[str, str]:
    package_name = f"dev.hama.generated.{slug.lower()}"
    package_path = package_name.replace(".", "/")
    safe_label = label.strip() or "Generated CS3 Provider"
    return {
        "settings.gradle.kts": 'rootProject.name = "GeneratedCS3Plugin"\ninclude("GeneratedProvider")\n',
        "gradle.properties": "org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8\nandroid.useAndroidX=true\nandroid.enableJetifier=true\n",
        "build.gradle.kts": """import com.android.build.gradle.BaseExtension
import com.lagradost.cloudstream3.gradle.CloudstreamExtension
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile
buildscript {
    repositories { google(); mavenCentral(); maven("https://jitpack.io") }
    dependencies {
        classpath("com.android.tools.build:gradle:8.7.3")
        classpath("com.github.recloudstream:gradle:-SNAPSHOT")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.0")
    }
}
allprojects { repositories { google(); mavenCentral(); maven("https://jitpack.io") } }
fun Project.cloudstream(configuration: CloudstreamExtension.() -> Unit) =
    extensions.getByName<CloudstreamExtension>("cloudstream").configuration()
fun Project.android(configuration: BaseExtension.() -> Unit) =
    extensions.getByName<BaseExtension>("android").configuration()
subprojects {
    apply(plugin = "com.android.library")
    apply(plugin = "kotlin-android")
    apply(plugin = "com.lagradost.cloudstream3.gradle")
    cloudstream { setRepo(System.getenv("GITHUB_REPOSITORY") ?: "generated/local") }
    android {
        namespace = "dev.hama.generated"
        defaultConfig { minSdk = 21; compileSdkVersion(35); targetSdk = 35 }
        compileOptions {
            sourceCompatibility = JavaVersion.VERSION_1_8
            targetCompatibility = JavaVersion.VERSION_1_8
        }
        tasks.withType<KotlinJvmCompile> {
            compilerOptions {
                jvmTarget.set(JvmTarget.JVM_1_8)
                freeCompilerArgs.addAll("-Xno-call-assertions", "-Xno-param-assertions", "-Xno-receiver-assertions")
            }
        }
    }
    dependencies {
        val cloudstream by configurations
        val implementation by configurations
        cloudstream("com.lagradost:cloudstream3:pre-release")
        implementation(kotlin("stdlib"))
        implementation("com.github.Blatzar:NiceHttp:0.4.11")
        implementation("org.jsoup:jsoup:1.18.3")
    }
}
""",
        "GeneratedProvider/build.gradle.kts": """version = 1
cloudstream {
    description = "Generated Cloudstream provider scaffold. API integration required."
    authors = listOf("HAMA CS3 Smart Generator")
    status = 3
    tvTypes = listOf("Movie")
    language = "en"
    requiresResources = false
}
""",
        f"GeneratedProvider/src/main/kotlin/{package_path}/GeneratedPlugin.kt": f"""package {package_name}
import android.content.Context
import com.lagradost.cloudstream3.plugins.CloudstreamPlugin
import com.lagradost.cloudstream3.plugins.Plugin
@CloudstreamPlugin
class GeneratedPlugin : Plugin() {{
    override fun load(context: Context) {{
        registerMainAPI(GeneratedProvider())
    }}
}}
""",
        f"GeneratedProvider/src/main/kotlin/{package_path}/GeneratedProvider.kt": f"""package {package_name}
import com.lagradost.cloudstream3.HomePageResponse
import com.lagradost.cloudstream3.LoadResponse
import com.lagradost.cloudstream3.MainAPI
import com.lagradost.cloudstream3.MainPageData
import com.lagradost.cloudstream3.MainPageRequest
import com.lagradost.cloudstream3.SearchResponse
import com.lagradost.cloudstream3.TvType
import com.lagradost.cloudstream3.newEpisode
import com.lagradost.cloudstream3.newHomePageResponse
import com.lagradost.cloudstream3.newLiveStreamLoadResponse
import com.lagradost.cloudstream3.newMovieLoadResponse
import com.lagradost.cloudstream3.newSubtitleFile
import com.lagradost.cloudstream3.newTvSeriesLoadResponse
import com.lagradost.cloudstream3.utils.newExtractorLink
/**
 * Cloudstream lifecycle bridge. It remains inert until an evidence-backed backend is injected.
 */
class GeneratedProvider(
    private val backend: ProviderBackend? = null
) : MainAPI() {{
    override var mainUrl = "https://example.invalid/"
    override var name = {_kotlin_string(safe_label)}
    override var lang = "en"
    override val supportedTypes = setOf(TvType.Movie, TvType.TvSeries, TvType.Live)
    override val hasMainPage = backend != null
    override val mainPage = listOf(
        MainPageData("Home", "home", false),
        MainPageData("Categories", "categories", false)
    )

    override suspend fun search(query: String): List<SearchResponse> =
        backend?.search(query)?.let {{ items -> mapProviderItems(items) }} ?: emptyList()

    override suspend fun getMainPage(
        page: Int,
        request: MainPageRequest
    ): HomePageResponse? {{
        val activeBackend = backend ?: return null
        val items = if (request.data == "categories") {{
            activeBackend.categories()
        }} else {{
            activeBackend.home()
        }}
        return newHomePageResponse(request, mapProviderItems(items))
    }}

    override suspend fun load(url: String): LoadResponse? {{
        val activeBackend = backend ?: return null
        val item = activeBackend.details(url) ?: return null
        val itemUrl = item.url ?: item.id
        return when (item.kind) {{
            ContentKind.MOVIE -> newMovieLoadResponse(
                name = item.title,
                url = itemUrl,
                type = TvType.Movie,
                dataUrl = item.id
            ) {{
                posterUrl = item.posterUrl
                plot = item.description
                year = item.year
                tags = item.tags
            }}
            ContentKind.LIVE -> newLiveStreamLoadResponse(
                name = item.title,
                url = itemUrl,
                dataUrl = item.id
            ) {{
                posterUrl = item.posterUrl
            }}
            ContentKind.SERIES -> {{
                val episodes = activeBackend.episodes(item.id).map {{ episodeItem ->
                    newEpisode(episodeItem.id, {{
                        name = episodeItem.title
                        season = episodeItem.season
                        episode = episodeItem.episode
                        posterUrl = episodeItem.posterUrl
                        description = episodeItem.description
                    }}, false)
                }}
                newTvSeriesLoadResponse(
                    name = item.title,
                    url = itemUrl,
                    type = TvType.TvSeries,
                    episodes = episodes
                ) {{
                    posterUrl = item.posterUrl
                    plot = item.description
                    year = item.year
                    tags = item.tags
                }}
            }}
            ContentKind.EPISODE -> null
        }}
    }}

    override suspend fun loadLinks(
        data: String,
        isCasting: Boolean,
        subtitleCallback: (com.lagradost.cloudstream3.SubtitleFile) -> Unit,
        callback: (com.lagradost.cloudstream3.utils.ExtractorLink) -> Unit
    ): Boolean {{
        val playback = backend?.resolvePlayback(data) ?: return false
        callback(newExtractorLink(source = name, name = name, url = playback.url) {{
            headers = playback.headers
        }})
        playback.subtitles.forEach {{ subtitle ->
            subtitleCallback(newSubtitleFile(
                lang = subtitle.language ?: "Unknown",
                url = subtitle.url
            ) {{
                headers = subtitle.headers.ifEmpty {{ playback.headers }}
            }})
        }}
        return true
    }}
}}
""",
        f"GeneratedProvider/src/main/kotlin/{package_path}/ProviderSearchMapper.kt": f"""package {package_name}

import com.lagradost.cloudstream3.MainAPI
import com.lagradost.cloudstream3.SearchResponse

/**
 * Converts verified backend items into Cloudstream search cards.
 * Episodes are intentionally excluded; they belong to a series load response.
 */
@Suppress("DEPRECATION_ERROR")
fun MainAPI.mapProviderItems(items: List<ProviderItem>): List<SearchResponse> =
    items.mapNotNull {{ item ->
        val itemUrl = item.url ?: item.id
        when (item.kind) {{
            ContentKind.LIVE -> com.lagradost.cloudstream3.LiveSearchResponse(
                name = item.title,
                url = itemUrl,
                apiName = name,
                type = com.lagradost.cloudstream3.TvType.Live,
                posterUrl = item.posterUrl
            )
            ContentKind.MOVIE -> com.lagradost.cloudstream3.MovieSearchResponse(
                name = item.title,
                url = itemUrl,
                apiName = name,
                type = com.lagradost.cloudstream3.TvType.Movie,
                posterUrl = item.posterUrl
            )
            ContentKind.SERIES -> com.lagradost.cloudstream3.TvSeriesSearchResponse(
                name = item.title,
                url = itemUrl,
                apiName = name,
                type = com.lagradost.cloudstream3.TvType.TvSeries,
                posterUrl = item.posterUrl
            )
            ContentKind.EPISODE -> null
        }}
    }}
""",
        f"GeneratedProvider/src/main/kotlin/{package_path}/ProviderRuntime.kt": f"""package {package_name}

/** Typed integration boundary. Implement only from verified app traffic and source behavior. */
enum class ContentKind {{ LIVE, MOVIE, SERIES, EPISODE }}

data class ProviderItem(
    val id: String,
    val title: String,
    val kind: ContentKind,
    val url: String? = null,
    val posterUrl: String? = null,
    val parentId: String? = null,
    val description: String? = null,
    val year: Int? = null,
    val tags: List<String>? = null,
    val season: Int? = null,
    val episode: Int? = null
)

data class ProviderSession(
    val accessToken: String? = null,
    val refreshToken: String? = null,
    val cookies: Map<String, String> = emptyMap(),
    val expiresAtEpochSeconds: Long? = null
)

/** Host implementations must use platform-secure storage; the generator stores no secrets. */
interface ProviderSessionStore {{
    suspend fun read(): ProviderSession?
    suspend fun write(session: ProviderSession)
    suspend fun clear()
}}

/** Authentication policy is injected per app; no OAuth, cookie, or token format is assumed. */
interface ProviderAuthenticator {{
    suspend fun authenticate(previous: ProviderSession?): ProviderSession
    suspend fun refresh(session: ProviderSession): ProviderSession?
}}

interface ProviderRequestAuthorizer {{
    suspend fun headers(session: ProviderSession?): Map<String, String>
}}

data class SubtitleDescriptor(
    val url: String,
    val language: String? = null,
    val headers: Map<String, String> = emptyMap()
)

data class PlaybackDescriptor(
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val subtitles: List<SubtitleDescriptor> = emptyList()
)

interface ProviderBackend {{
    suspend fun search(query: String): List<ProviderItem>
    suspend fun home(): List<ProviderItem>
    suspend fun categories(): List<ProviderItem>
    suspend fun details(itemId: String): ProviderItem?
    suspend fun episodes(seriesId: String): List<ProviderItem>
    suspend fun resolvePlayback(itemId: String): PlaybackDescriptor?
}}
""",
    }

def generate_cs3_package(report: dict[str, Any], output_dir: str | Path, plugin_name: str | None = None) -> dict[str, Any]:
    if plugin_name is not None and (not isinstance(plugin_name, str) or len(plugin_name) > 120):
        raise ValueError("plugin_name must be a string of at most 120 characters")
    target = Path(output_dir)
    target.mkdir(parents=True, exist_ok=True)
    payload = build_blueprint(report).to_dict()
    contract = build_integration_contract(report)
    architecture = build_plugin_architecture(report)
    _write_text_atomic(target / "cs3_blueprint.json", json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    _write_text_atomic(target / "plugin_architecture.json", json.dumps(architecture, indent=2, ensure_ascii=False) + "\n")
    _write_text_atomic(target / "provider_contract.json", json.dumps(contract, indent=2, ensure_ascii=False) + "\n")
    preflight = validate_integration_contract(contract)
    _write_text_atomic(target / "integration_preflight.json", json.dumps(preflight, indent=2, ensure_ascii=False) + "\n")
    label = (plugin_name or payload.get("app_label") or payload.get("package_name") or "Generated CS3 Provider").strip()
    generated = _plugin_files(label, _slug(label))
    package_name = f"dev.hama.generated.{_slug(label).lower()}"
    package_path = package_name.replace(".", "/")
    generated[f"GeneratedProvider/src/main/kotlin/{package_path}/PluginArchitecture.kt"] = f\"\"\"package {package_name}

/** Generic Cloudstream lifecycle and provider hook contract. */
enum class ProviderHook {{ MAIN_PAGE, SEARCH, DETAILS, PLAYBACK_LINKS, SUPPORTED_TYPES }}

data class ProviderArchitecture(
    val entryPointBase: String = \"com.lagradost.cloudstream3.plugins.Plugin\",
    val providerBase: String = \"com.lagradost.cloudstream3.MainAPI\",
    val registrationMethod: String = \"registerMainAPI\",
    val hooks: Set<ProviderHook> = ProviderHook.values().toSet()
)

/** Runtime integration remains evidence-gated; this contract does not invent app behavior. */
object GeneratedProviderArchitecture {{
    val contract = ProviderArchitecture()
    const val runtimeReady = false
    const val evidencePolicy = \"Only confirmed app-specific evidence can enable runtime adapters.\"
}}
\"\"\"
    generated[f"GeneratedProvider/src/main/kotlin/{package_path}/ProviderRuntimeEngine.kt"] = f\"\"\"package {package_name}

import org.json.JSONObject
import java.net.URI

/** Request handed to a transport supplied by the host integration. */
data class RuntimeRequest(
    val method: String,
    val url: String,
    val query: Map<String, String> = emptyMap(),
    val headers: Map<String, String> = emptyMap(),
    val body: String? = null
)

data class RuntimeResponse(val statusCode: Int, val body: String)

/** No network implementation is bundled: callers must explicitly inject an approved transport. */
fun interface RuntimeTransport {{
    suspend fun execute(request: RuntimeRequest): RuntimeResponse
}}

data class RuntimeOperation(
    val method: String,
    val path: String,
    val evidenceStatus: String,
    val evidenceRefs: List<String>
)

class ProviderRuntimeEngine(
    private val baseUrl: String,
    private val operations: Map<String, RuntimeOperation>,
    private val transport: RuntimeTransport
) {{
    private val baseUri: URI = URI(baseUrl)

    init {{
        require(baseUri.scheme == "https" && !baseUri.host.isNullOrBlank())
        require(baseUri.userInfo == null && baseUri.query == null && baseUri.fragment == null)
        require(!baseUri.isOpaque && baseUri.port in -1..65535)
    }}

    private fun isSafeRelativePath(path: String): Boolean {{
        if (!path.startsWith("/") || path.startsWith("//")) return false
        if (path.contains('\\\\') || path.any {{ it.code < 32 }}) return false
        val lowered = path.lowercase(java.util.Locale.ROOT)
        if (listOf("%2e", "%2f", "%5c").any {{ lowered.contains(it) }}) return false
        return try {{
            val parsed = URI(path)
            parsed.scheme == null && parsed.rawAuthority == null &&
                parsed.rawQuery == null && parsed.rawFragment == null &&
                parsed.path.split("/").none {{ it == ".." }}
        }} catch (_: Exception) {{
            false
        }}
    }}

    suspend fun execute(
        operationName: String,
        query: Map<String, String> = emptyMap(),
        headers: Map<String, String> = emptyMap(),
        body: String? = null
    ): RuntimeResponse {{
        val operation = operations[operationName]
            ?: throw IllegalStateException("Runtime operation is not configured: " + operationName)

        require(operation.evidenceStatus == "CONFIRMED") {{
            "Runtime operation lacks confirmed evidence: " + operationName
        }}
        require(operation.evidenceRefs.isNotEmpty()) {{
            "Runtime operation has no evidence references: " + operationName
        }}
        val method = operation.method.uppercase(java.util.Locale.ROOT)
        require(method in setOf("GET", "POST", "PUT", "PATCH", "DELETE"))
        require(isSafeRelativePath(operation.path))

        val resolved = baseUri.resolve(operation.path)
        require(resolved.scheme == "https" && resolved.host.equals(baseUri.host, ignoreCase = true))
        require(resolved.userInfo == null && resolved.query == null && resolved.fragment == null)

        return transport.execute(
            RuntimeRequest(
                method = method,
                url = resolved.toASCIIString(),
                query = query.toMap(),
                headers = headers.toMap(),
                body = body
            )
        )
    }}

    companion object {{
        /** Parses only explicit runtime config; it never infers endpoints from analysis symbols. */
        fun fromJson(config: JSONObject, transport: RuntimeTransport): ProviderRuntimeEngine {{
            require(config.optInt("schema_version", -1) == 1)
            val baseUrl = config.optString("base_url", "")
            val source = config.optJSONObject("operations")
                ?: throw IllegalArgumentException("Runtime operations object is missing")
            val parsed = mutableMapOf<String, RuntimeOperation>()
            val names = listOf("search", "home", "categories", "details", "episodes", "playback")
            for (name in names) {{
                val item = source.optJSONObject(name) ?: continue
                val refsJson = item.optJSONArray("evidence_refs")
                val refs = mutableListOf<String>()
                if (refsJson != null) {{
                    for (index in 0 until refsJson.length()) {{
                        val ref = refsJson.optString(index, "")
                        if (ref.isNotBlank()) refs.add(ref)
                    }}
                }}
                val request = item.optJSONObject("request")
                    ?: throw IllegalArgumentException("Request mapping is missing: " + name)
                parsed[name] = RuntimeOperation(
                    method = request.optString("method", ""),
                    path = request.optString("path", ""),
                    evidenceStatus = item.optString("evidence_status", "UNKNOWN"),
                    evidenceRefs = refs
                )
            }}
            return ProviderRuntimeEngine(baseUrl, parsed, transport)
        }}
    }}
}}
"""
    for relative_path, content in generated.items():
        destination = target / relative_path
        _write_text_atomic(destination, content)
    readme = [
        "# Generated Cloudstream CS3 plugin scaffold", "",
        "Build status: buildable starter project (API integration not yet implemented).",
        f"Evidence assessment: {payload['generation_status']}", "",
        "Requires JDK 17, Android SDK, and Gradle 8.9.",
        "Build command: gradle --no-daemon :GeneratedProvider:assembleRelease", "",
        "This creates a Cloudstream provider module package.", "",
        "provider_contract.json preserves evidence and lists the app-specific mappings still required.",
        "plugin_architecture.json records the generic Plugin -> MainAPI -> operation engine contract.", "",
        "Runtime limitations:",
        "- Search, home, categories, details, episodes, playback, and subtitle hooks are wired to the typed backend boundary.",
        "- The generated plugin registers no backend by default; content methods remain inert until an evidence-backed backend is injected.",
        "- Playback response headers and per-subtitle headers are forwarded from the backend without inventing values.",
        "- example.invalid is a reserved placeholder, not the analyzed app server.",
        "- No endpoints, credentials, sessions, stream URLs, or content are invented.",
        "- Authentication and session lifecycle must be implemented by a backend using confirmed app-specific evidence.",
        "- A successful Gradle build proves compilation/package generation only, not working playback.", "",
        "Evidence blockers:"
    ]
    readme.extend(f"- {item}" for item in payload["blockers"])
    readme.extend(["", "Generated files include root Gradle settings/build files, a provider module, Kotlin plugin entry point, MainAPI provider, and cs3_blueprint.json.", ""])
    _write_text_atomic(target / "README.md", "\n".join(readme))
    manifest_entries = []
    manifest_paths = sorted(
        [target / "cs3_blueprint.json", target / "plugin_architecture.json", target / "provider_contract.json",
         target / "integration_preflight.json", target / "README.md"]
        + [target / relative_path for relative_path in generated]
    )
    for path in manifest_paths:
        raw = path.read_bytes()
        manifest_entries.append({
            "path": path.relative_to(target).as_posix(),
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
    manifest = {
        "schema_version": 1,
        "generator": "HAMA CS3 Smart Generator",
        "artifact_type": "CLOUDSTREAM_CS3_STARTER_SCAFFOLD",
        "integration_status": contract["integration_status"],
        "preflight_status": preflight["status"],
        "files": manifest_entries,
    }
    _write_text_atomic(target / "generation_manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    release_context = report.get("release_gate_context", report) if isinstance(report, dict) else report
    release_readiness = evaluate_release_gate(release_context, target / "generation_manifest.json", contract)
    return {
        "generation_status": payload["generation_status"],
        "plugin_scaffold_status": "BUILDABLE_SCAFFOLD_GENERATED",
        "plugin_name": label,
        "plugin_project_path": str(target),
        "blueprint_path": str(target / "cs3_blueprint.json"),
        "readme_path": str(target / "README.md"),
        "generated_files": sorted(generated.keys()) + ["cs3_blueprint.json", "provider_contract.json", "integration_preflight.json", "README.md", "generation_manifest.json"],
        "manifest_path": str(target / "generation_manifest.json"),
        "manifest_sha256": hashlib.sha256((target / "generation_manifest.json").read_bytes()).hexdigest(),
        "integration_status": contract["integration_status"],
        "integration_preflight_status": preflight["status"],
        "integration_preflight_blockers": preflight["blockers"],
        "release_readiness": release_readiness,
        "blockers": payload["blockers"],
    }
