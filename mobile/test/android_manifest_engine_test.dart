import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/android_manifest_engine.dart';

Uint8List _axmlFixture() {
  final strings = [
    'manifest', 'package', 'org.example.fixture', 'versionCode', '7',
    'versionName', '1.2.3', 'uses-permission', 'name',
    'android.permission.INTERNET', 'application', 'label', 'Fixture App',
    'activity', '.MainActivity',
  ];
  final encoded = <List<int>>[];
  for (final value in strings) {
    final bytes = value.codeUnits;
    encoded.add([bytes.length, bytes.length, ...bytes, 0]);
  }
  final poolHeader = 28;
  final offsets = <int>[];
  var cursor = 0;
  for (final value in encoded) {
    offsets.add(cursor);
    cursor += value.length;
  }
  final poolSize = poolHeader + 4 * strings.length + cursor;
  final pool = Uint8List(poolSize);
  final p = ByteData.sublistView(pool);
  p.setUint16(0, 1, Endian.little);
  p.setUint16(2, poolHeader, Endian.little);
  p.setUint32(4, poolSize, Endian.little);
  p.setUint32(8, strings.length, Endian.little);
  p.setUint32(16, 0x100, Endian.little);
  p.setUint32(20, poolHeader + 4 * strings.length, Endian.little);
  for (var i = 0; i < strings.length; i++) {
    p.setUint32(poolHeader + i * 4, offsets[i], Endian.little);
    pool.setRange(poolHeader + 4 * strings.length + offsets[i],
      poolHeader + 4 * strings.length + offsets[i] + encoded[i].length, encoded[i]);
  }

  Uint8List element(int nameIndex, List<(int, int)> attrs) {
    const header = 16;
    const ext = 20;
    const attrSize = 20;
    final size = header + ext + attrs.length * attrSize;
    final out = Uint8List(size);
    final d = ByteData.sublistView(out);
    d.setUint16(0, 0x0102, Endian.little);
    d.setUint16(2, header, Endian.little);
    d.setUint32(4, size, Endian.little);
    d.setUint32(header + 4, nameIndex, Endian.little);
    d.setUint16(header + 8, ext, Endian.little);
    d.setUint16(header + 10, attrSize, Endian.little);
    d.setUint16(header + 12, attrs.length, Endian.little);
    for (var i = 0; i < attrs.length; i++) {
      final at = header + ext + i * attrSize;
      final (key, value) = attrs[i];
      d.setUint32(at + 4, key, Endian.little);
      d.setUint32(at + 8, value, Endian.little);
      d.setUint32(at + 16, 0, Endian.little);
    }
    return out;
  }

  final chunks = [
    pool,
    element(0, [(1, 2), (3, 4), (5, 6)]),
    element(7, [(8, 9)]),
    element(10, [(11, 12)]),
    element(13, [(8, 14)]),
  ];
  final total = 8 + chunks.fold<int>(0, (sum, c) => sum + c.length);
  final result = Uint8List(total);
  final root = ByteData.sublistView(result);
  root.setUint16(0, 0x0003, Endian.little);
  root.setUint16(2, 8, Endian.little);
  root.setUint32(4, total, Endian.little);
  var at = 8;
  for (final chunk in chunks) {
    result.setRange(at, at + chunk.length, chunk);
    at += chunk.length;
  }
  return result;
}

void main() {
  test('extracts package, version, permissions and components', () {
    final result = AndroidManifestEngine.inspect(_axmlFixture());
    expect(result.packageName, 'org.example.fixture');
    expect(result.versionCode, '7');
    expect(result.versionName, '1.2.3');
    expect(result.permissions, contains('android.permission.INTERNET'));
    expect(result.applicationLabel, 'Fixture App');
    expect(result.activities, contains('.MainActivity'));
  });

  test('rejects malformed binary XML', () {
    expect(() => AndroidManifestEngine.inspect(Uint8List(12)),
      throwsA(isA<FormatException>()));
  });
}
