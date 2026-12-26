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
}
