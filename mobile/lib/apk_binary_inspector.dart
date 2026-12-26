import 'dart:convert';
import 'dart:typed_data';

/// Bounds-checked reader for the public Android DEX table structures.
/// It reads string_ids, type_ids and class_defs; it does not decompile code.
class AndroidDexInspection {
  const AndroidDexInspection({
    required this.stringCount,
    required this.classCount,
    required this.strings,
  });
  final int stringCount;
  final int classCount;
  final List<String> strings;
}

class AndroidDexInspector {
  static AndroidDexInspection inspect(Uint8List data) {
    if (data.length < 112 ||
        data[0] != 0x64 || data[1] != 0x65 ||
        data[2] != 0x78 || data[3] != 0x0A ||
        data[7] != 0) {
      throw const FormatException('Invalid DEX header');
    }
    final view = ByteData.sublistView(data);
    int u32(int offset) {
      if (offset < 0 || offset + 4 > data.length) {
        throw const FormatException('DEX table offset is out of bounds');
      }
      return view.getUint32(offset, Endian.little);
    }
    final fileSize = u32(32);
    if (fileSize != data.length) {
      throw const FormatException('DEX file_size does not match archive entry');
    }
    final stringCount = u32(56);
    final stringOffset = u32(60);
    final typeCount = u32(64);
    final typeOffset = u32(68);
    final classCount = u32(96);
    final classOffset = u32(100);
    void checkTable(int count, int offset, int width, String name) {
      if (count > 2000000 || (count > 0 &&
          (offset < 112 || offset + count * width > data.length))) {
        throw FormatException('Invalid DEX $name table');
      }
    }
    checkTable(stringCount, stringOffset, 4, 'string_ids');
    checkTable(typeCount, typeOffset, 4, 'type_ids');
    checkTable(classCount, classOffset, 32, 'class_defs');

    int readUleb(int offset) {
      var value = 0;
      var shift = 0;
      for (var i = 0; i < 5; i++) {
        if (offset + i >= data.length) {
          throw const FormatException('Truncated DEX ULEB128');
        }
        final byte = data[offset + i];
        value |= (byte & 0x7f) << shift;
        if ((byte & 0x80) == 0) return value;
        shift += 7;
      }
      throw const FormatException('Invalid DEX ULEB128');
    }

    final strings = <String>[];
    for (var i = 0; i < stringCount; i++) {
      final dataOffset = u32(stringOffset + i * 4);
      if (dataOffset < 112 || dataOffset >= data.length) {
        throw const FormatException('DEX string_data offset is invalid');
      }
      final prefix = readUleb(dataOffset);
      var cursor = dataOffset;
      while (cursor < data.length && (data[cursor] & 0x80) != 0) {
        cursor++;
      }
      if (cursor >= data.length) {
        throw const FormatException('Truncated DEX string length');
      }
      cursor++;
      final start = cursor;
      while (cursor < data.length && data[cursor] != 0) {
        cursor++;
      }
      if (cursor >= data.length) {
        throw const FormatException('Unterminated DEX string');
      }
      // DEX strings are MUTF-8. Latin-1 preserves ASCII identifiers and
      // non-ASCII bytes without corrupting offsets; no executable code is run.
      final value = latin1.decode(data.sublist(start, cursor), allowInvalid: true);
      if (prefix >= 0 && value.isNotEmpty) strings.add(value);
    }
    return AndroidDexInspection(
      stringCount: stringCount,
      classCount: classCount,
      strings: List.unmodifiable(strings),
    );
  }
}
