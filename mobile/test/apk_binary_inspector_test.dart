import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/apk_binary_inspector.dart';


Uint8List _dexWithDeclaredProviderHook() {
  final strings = [
    'Lorg/example/Provider;',
    'Lcom/lagradost/cloudstream3/MainAPI;',
    'search',
  ];
  const stringIdsOff = 112;
  const typeIdsOff = 124;
  const protoIdsOff = 132;
  const methodIdsOff = 144;
  const classDefsOff = 152;
  const classDataOff = 184;
  final classData = [0, 0, 1, 0, 0, 1, 0];
  var dataOffset = classDataOff + classData.length;
  final stringData = <int>[];
  final stringOffsets = <int>[];
  for (final value in strings) {
    stringOffsets.add(dataOffset + stringData.length);
    final chars = value.codeUnits;
    stringData.add(chars.length);
    stringData.addAll(chars);
    stringData.add(0);
  }
  final fileSize = dataOffset + stringData.length;
  final bytes = Uint8List(fileSize);
  bytes.setRange(0, 8, [0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0]);
  final view = ByteData.sublistView(bytes);
  view.setUint32(32, fileSize, Endian.little);
  view.setUint32(56, strings.length, Endian.little);
  view.setUint32(60, stringIdsOff, Endian.little);
  view.setUint32(64, 2, Endian.little);
  view.setUint32(68, typeIdsOff, Endian.little);
  view.setUint32(72, 1, Endian.little);
  view.setUint32(76, protoIdsOff, Endian.little);
  view.setUint32(88, 1, Endian.little);
  view.setUint32(92, methodIdsOff, Endian.little);
  view.setUint32(96, 1, Endian.little);
  view.setUint32(100, classDefsOff, Endian.little);
  for (var i = 0; i < strings.length; i++) {
    view.setUint32(stringIdsOff + i * 4, stringOffsets[i], Endian.little);
  }
  view.setUint32(typeIdsOff, 0, Endian.little);
  view.setUint32(typeIdsOff + 4, 1, Endian.little);
  view.setUint16(methodIdsOff, 0, Endian.little);
  view.setUint16(methodIdsOff + 2, 0, Endian.little);
  view.setUint32(methodIdsOff + 4, 2, Endian.little);
  view.setUint32(classDefsOff, 0, Endian.little);
  view.setUint32(classDefsOff + 8, 1, Endian.little);
  view.setUint32(classDefsOff + 24, classDataOff, Endian.little);
  bytes.setRange(classDataOff, classDataOff + classData.length, classData);
  bytes.setRange(dataOffset, fileSize, stringData);
  return bytes;
}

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

  test('reads declared methods and class superclass from class_data', () {
    final result = AndroidDexInspector.inspect(_dexWithDeclaredProviderHook());
    expect(result.classDescriptors, ['Lorg/example/Provider;']);
    expect(result.superDescriptors, ['Lcom/lagradost/cloudstream3/MainAPI;']);
    expect(result.declaredMethodSymbols, ['Lorg/example/Provider;->search']);
  });
}