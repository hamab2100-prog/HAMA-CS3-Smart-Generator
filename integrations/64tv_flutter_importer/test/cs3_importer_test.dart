import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:hama_64tv_cs3_importer/cs3_importer.dart';
import 'package:test/test.dart';

Uint8List packageBytes({bool tamper = false}) {
  final files = <String, List<int>>{
    'catalog.json': utf8.encode(jsonEncode({
      'schema_version': 1,
      'items': {
        'categories': [],
        'channels': [{'id': 'ch-1', 'name': 'News'}],
        'movies': [], 'series': [], 'seasons': [], 'episodes': [],
      }
    })),
    'source_adapter.json': utf8.encode(jsonEncode({
      'schema_version': 1,
      'operations': [{
        'id': 'channels', 'capability': 'CHANNELS', 'connector': 'REST_JSON',
        'method': 'GET', 'endpoint': 'https://api.example.test/channels',
        'evidence_status': 'CONFIRMED', 'auth_mode': 'NONE',
      }]
    })),
    'evidence.json': utf8.encode(jsonEncode({'findings': []})),
  };
  final manifest = utf8.encode(jsonEncode({
    'format': '64tv.cs3',
    'schema_version': 1,
    'plugin': {'name': 'Sample TV'},
    'generation_status': 'READY',
    'files': files.entries.map((entry) => {
      'path': entry.key,
      'size': entry.value.length,
      'sha256': tamper && entry.key == 'catalog.json'
          ? List.filled(64, '0').join()
          : sha256.convert(entry.value).toString(),
    }).toList(),
  }));
  final archive = Archive();
  for (final entry in files.entries) {
    archive.addFile(ArchiveFile(entry.key, entry.value.length, entry.value));
  }
  archive.addFile(ArchiveFile('manifest.json', manifest.length, manifest));
  return Uint8List.fromList(ZipEncoder().encode(archive));
}

void main() {
  test('imports catalog and confirmed source operations', () {
    final result = const Cs3PackageImporter().importBytes(packageBytes());
    expect(result.name, 'Sample TV');
    expect(result.generationStatus, 'READY');
    expect(result.catalog.channels.single['name'], 'News');
    expect(result.operations.single.endpoint.host, 'api.example.test');
  });

  test('rejects an integrity mismatch', () {
    expect(
      () => const Cs3PackageImporter().importBytes(packageBytes(tamper: true)),
      throwsA(isA<Cs3ImportException>()),
    );
  });
}
