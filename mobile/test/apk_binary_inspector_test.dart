import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/apk_binary_inspector.dart';

void main() {
  test('rejects a non-DEX byte sequence instead of scanning raw binary', () {
    expect(
      () => AndroidDexInspector.inspect(Uint8List.fromList([1, 2, 3, 4])),
      throwsFormatException,
    );
  });

  test('rejects truncated DEX headers', () {
    final bytes = Uint8List(112);
    bytes.setRange(0, 8, [0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0]);
    expect(() => AndroidDexInspector.inspect(bytes), throwsFormatException);
  });

  test('reads the DEX string_ids table from a minimal valid DEX file', () {
    final bytes = Uint8List(121);
    bytes.setRange(0, 8, [0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0]);
    final data = ByteData.sublistView(bytes);
    data.setUint32(32, bytes.length, Endian.little);
    data.setUint32(56, 1, Endian.little);
    data.setUint32(60, 112, Endian.little);
    data.setUint32(112, 116, Endian.little);
    bytes.setRange(116, 121, [3, 0x61, 0x62, 0x63, 0]);
    final result = AndroidDexInspector.inspect(bytes);
    expect(result.stringCount, 1);
    expect(result.classCount, 0);
    expect(result.strings, ['abc']);
  });
}