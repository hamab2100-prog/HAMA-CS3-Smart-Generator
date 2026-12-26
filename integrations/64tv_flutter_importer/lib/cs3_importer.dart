import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';

const _format = '64tv.cs3';
const _schemaVersion = 1;
const _maxArchiveBytes = 32 * 1024 * 1024;
const _maxEntries = 64;
const _maxEntryBytes = 8 * 1024 * 1024;

class Cs3ImportException implements Exception {
  const Cs3ImportException(this.message);
  final String message;
  @override
  String toString() => 'Cs3ImportException: $message';
}

class Cs3SourceOperation {
  const Cs3SourceOperation({
    required this.id,
    required this.capability,
    required this.connector,
    required this.method,
    required this.endpoint,
    required this.authMode,
  });
  final String id;
  final String capability;
  final String connector;
  final String method;
  final Uri endpoint;
  final String authMode;

  factory Cs3SourceOperation.fromJson(Map<String, dynamic> json) {
    final endpoint = Uri.tryParse(json['endpoint']?.toString() ?? '');
    if (endpoint == null || endpoint.scheme != 'https' ||
        endpoint.host.isEmpty || endpoint.userInfo.isNotEmpty ||
        endpoint.hasQuery || endpoint.hasFragment) {
      throw const Cs3ImportException('Invalid source endpoint');
    }
    final connector = json['connector']?.toString() ?? '';
    if (!const {'REST_JSON', 'GRAPHQL_JSON', 'M3U', 'STATIC_JSON'}.contains(connector)) {
      throw const Cs3ImportException('Unsupported source connector');
    }
    final method = (json['method']?.toString() ?? 'GET').toUpperCase();
    if (method != 'GET' && method != 'POST') {
      throw const Cs3ImportException('Unsupported HTTP method');
    }
    if (json['evidence_status'] != 'CONFIRMED') {
      throw const Cs3ImportException('Unconfirmed source operation');
    }
    return Cs3SourceOperation(
      id: json['id']?.toString() ?? '',
      capability: json['capability']?.toString() ?? '',
      connector: connector,
      method: method,
      endpoint: endpoint,
      authMode: json['auth_mode'] == 'USER_SESSION_REQUIRED'
          ? 'USER_SESSION_REQUIRED' : 'NONE',
    );
  }
}

class Cs3Catalog {
  const Cs3Catalog({required this.items});
  final Map<String, List<Map<String, dynamic>>> items;
  List<Map<String, dynamic>> get channels => items['channels'] ?? const [];
  List<Map<String, dynamic>> get categories => items['categories'] ?? const [];
  List<Map<String, dynamic>> get movies => items['movies'] ?? const [];
  List<Map<String, dynamic>> get series => items['series'] ?? const [];
  List<Map<String, dynamic>> get seasons => items['seasons'] ?? const [];
  List<Map<String, dynamic>> get episodes => items['episodes'] ?? const [];
}

class Cs3Package {
  const Cs3Package({
    required this.manifest,
    required this.catalog,
    required this.operations,
    required this.evidence,
  });
  final Map<String, dynamic> manifest;
  final Cs3Catalog catalog;
  final List<Cs3SourceOperation> operations;
  final Map<String, dynamic> evidence;
  String get name => (manifest['plugin'] as Map?)?['name']?.toString() ?? 'Imported source';
  String get generationStatus => manifest['generation_status']?.toString() ?? 'BLOCKED';
}

class Cs3PackageImporter {
  const Cs3PackageImporter();

  Cs3Package importBytes(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > _maxArchiveBytes) {
      throw const Cs3ImportException('Package size limit exceeded');
    }
    late Archive archive;
    try {
      archive = ZipDecoder().decodeBytes(bytes, verify: true);
    } catch (_) {
      throw const Cs3ImportException('Invalid or corrupted ZIP package');
    }
    if (archive.files.length > _maxEntries) {
      throw const Cs3ImportException('Package entry limit exceeded');
    }
    final contents = <String, List<int>>{};
    for (final file in archive.files) {
      if (!file.isFile) continue;
      final name = file.name;
      if (_unsafePath(name)) throw const Cs3ImportException('Unsafe package path');
      if (file.size > _maxEntryBytes) {
        throw const Cs3ImportException('Package entry size limit exceeded');
      }
      if (contents.containsKey(name)) {
        throw const Cs3ImportException('Duplicate package entry');
      }
      final raw = file.content;
      final data = raw is List<int> ? Uint8List.fromList(raw) : Uint8List.fromList(raw.toList());
      contents[name] = data;
    }
    const required = {'manifest.json', 'catalog.json', 'source_adapter.json', 'evidence.json'};
    if (!contents.keys.toSet().containsAll(required)) {
      throw const Cs3ImportException('Required package file is missing');
    }
    final manifest = _decodeObject(contents['manifest.json']!);
    if (manifest['format'] != _format || manifest['schema_version'] != _schemaVersion) {
      throw const Cs3ImportException('Unsupported CS3 format or schema');
    }
    _verifyManifestFiles(manifest, contents);

    final catalogRoot = _decodeObject(contents['catalog.json']!);
    if (catalogRoot['schema_version'] != _schemaVersion || catalogRoot['items'] is! Map) {
      throw const Cs3ImportException('Invalid catalog schema');
    }
    final rawItems = Map<String, dynamic>.from(catalogRoot['items'] as Map);
    const domains = ['categories', 'channels', 'movies', 'series', 'seasons', 'episodes'];
    final items = <String, List<Map<String, dynamic>>>{};
    for (final domain in domains) {
      final records = rawItems[domain] ?? const [];
      if (records is! List || records.any((record) => record is! Map)) {
        throw Cs3ImportException('Invalid catalog domain: $domain');
      }
      items[domain] = records.map((record) => Map<String, dynamic>.from(record as Map)).toList(growable: false);
    }

    final sourceRoot = _decodeObject(contents['source_adapter.json']!);
    if (sourceRoot['schema_version'] != _schemaVersion || sourceRoot['operations'] is! List) {
      throw const Cs3ImportException('Invalid source adapter schema');
    }
    final operations = (sourceRoot['operations'] as List).map((item) {
      if (item is! Map) throw const Cs3ImportException('Invalid source operation');
      return Cs3SourceOperation.fromJson(Map<String, dynamic>.from(item));
    }).toList(growable: false);

    return Cs3Package(
      manifest: manifest,
      catalog: Cs3Catalog(items: items),
      operations: operations,
      evidence: _decodeObject(contents['evidence.json']!),
    );
  }

  bool _unsafePath(String name) {
    final slash = String.fromCharCode(92);
    if (name.isEmpty || name.startsWith('/') || name.startsWith(slash) ||
        name.contains(slash) || name.contains(':')) return true;
    return name.split('/').any((part) => part == '..' || part == '.');
  }

  Map<String, dynamic> _decodeObject(List<int> bytes) {
    try {
      final value = jsonDecode(utf8.decode(bytes));
      if (value is! Map) throw const Cs3ImportException('Expected JSON object');
      return Map<String, dynamic>.from(value);
    } catch (error) {
      if (error is Cs3ImportException) rethrow;
      throw const Cs3ImportException('Invalid JSON package entry');
    }
  }

  void _verifyManifestFiles(Map<String, dynamic> manifest, Map<String, List<int>> contents) {
    final files = manifest['files'];
    if (files is! List) throw const Cs3ImportException('Invalid manifest file list');
    final expected = <String, Map<String, dynamic>>{};
    for (final item in files) {
      if (item is! Map || item['path'] is! String) {
        throw const Cs3ImportException('Invalid manifest file entry');
      }
      final path = item['path'] as String;
      if (_unsafePath(path) || expected.containsKey(path)) {
        throw const Cs3ImportException('Unsafe or duplicate manifest path');
      }
      expected[path] = Map<String, dynamic>.from(item);
    }
    final actual = contents.keys.toSet()..remove('manifest.json');
    if (actual.length != expected.length || !actual.containsAll(expected.keys)) {
      throw const Cs3ImportException('Manifest file set mismatch');
    }
    for (final entry in expected.entries) {
      final data = contents[entry.key]!;
      if (entry.value['size'] != data.length ||
          entry.value['sha256'] != sha256.convert(data).toString()) {
        throw Cs3ImportException('Integrity check failed: ${entry.key}');
      }
    }
  }
}
