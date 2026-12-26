import 'dart:convert';
import 'dart:typed_data';

/// Bounds-checked reader for public Android DEX identifier and class tables.
/// It does not execute or decompile application code.
class AndroidDexInspection {
  const AndroidDexInspection({
    required this.stringCount,
    required this.classCount,
    required this.strings,
    required this.typeDescriptors,
    required this.classDescriptors,
    required this.superDescriptors,
    required this.methodSymbols,
    required this.declaredMethodSymbols,
  });
  final int stringCount;
  final int classCount;
  final List<String> strings;
  final List<String> typeDescriptors;
  final List<String> classDescriptors;
  final List<String> superDescriptors;
  final List<String> methodSymbols;
  final List<String> declaredMethodSymbols;
}

class AndroidDexInspector {
  static int _advanceUleb(Uint8List data, int offset) {
    for (var i = 0; i < 5; i++) {
      if (offset + i >= data.length) {
        throw const FormatException('Truncated DEX ULEB128');
      }
      if ((data[offset + i] & 0x80) == 0) return offset + i + 1;
    }
    throw const FormatException('Invalid DEX ULEB128');
  }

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
    int u16(int offset) {
      if (offset < 0 || offset + 2 > data.length) {
        throw const FormatException('DEX identifier offset is out of bounds');
      }
      return view.getUint16(offset, Endian.little);
    }

    final fileSize = u32(32);
    if (fileSize != data.length) {
      throw const FormatException('DEX file_size does not match archive entry');
    }
    final stringCount = u32(56);
    final stringOffset = u32(60);
    final typeCount = u32(64);
    final typeOffset = u32(68);
    final protoCount = u32(72);
    final protoOffset = u32(76);
    final fieldCount = u32(80);
    final fieldOffset = u32(84);
    final methodCount = u32(88);
    final methodOffset = u32(92);
    final classCount = u32(96);
    final classOffset = u32(100);

    void checkTable(int count, int offset, int width, String name) {
      if (count > 2000000 ||
          (count > 0 && (offset < 112 || offset + count * width > data.length))) {
        throw FormatException('Invalid DEX $name table');
      }
    }

    checkTable(stringCount, stringOffset, 4, 'string_ids');
    checkTable(typeCount, typeOffset, 4, 'type_ids');
    checkTable(protoCount, protoOffset, 12, 'proto_ids');
    checkTable(fieldCount, fieldOffset, 8, 'field_ids');
    checkTable(methodCount, methodOffset, 8, 'method_ids');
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

    // Keep empty strings so string_idx values remain aligned with string_ids.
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
      final value = latin1.decode(data.sublist(start, cursor), allowInvalid: true);
      if (prefix < 0) throw const FormatException('Invalid DEX string length');
      strings.add(value);
    }

    final typeDescriptors = <String>[];
    for (var i = 0; i < typeCount; i++) {
      final stringIndex = u32(typeOffset + i * 4);
      if (stringIndex >= strings.length) {
        throw const FormatException('DEX type descriptor string index is invalid');
      }
      typeDescriptors.add(strings[stringIndex]);
    }

    final methodSymbols = <String>[];
    for (var i = 0; i < methodCount; i++) {
      final offset = methodOffset + i * 8;
      final classIndex = u16(offset);
      final protoIndex = u16(offset + 2);
      final nameIndex = u32(offset + 4);
      if (classIndex >= typeDescriptors.length ||
          protoIndex >= protoCount ||
          nameIndex >= strings.length) {
        throw const FormatException('DEX method_id reference is invalid');
      }
      methodSymbols.add(
        '${typeDescriptors[classIndex]}->${strings[nameIndex]}',
      );
    }

    final classDescriptors = <String>[];
    final superDescriptors = <String>[];
    final classDataOffsets = <int>[];
    for (var i = 0; i < classCount; i++) {
      final offset = classOffset + i * 32;
      final classIndex = u32(offset);
      final superIndex = u32(offset + 8);
      if (classIndex >= typeDescriptors.length ||
          (superIndex != 0xffffffff && superIndex >= typeDescriptors.length)) {
        throw const FormatException('DEX class_def type reference is invalid');
      }
      classDescriptors.add(typeDescriptors[classIndex]);
      superDescriptors.add(
        superIndex == 0xffffffff ? '' : typeDescriptors[superIndex],
      );
      classDataOffsets.add(u32(offset + 24));
    }

    final declaredMethodSymbols = <String>[];
    for (final classDataOffset in classDataOffsets) {
      if (classDataOffset == 0) continue;
      if (classDataOffset < 112 || classDataOffset >= data.length) {
        throw const FormatException('DEX class_data offset is invalid');
      }
      var cursor = classDataOffset;
      final staticFields = readUleb(cursor); cursor = _advanceUleb(data, cursor);
      final instanceFields = readUleb(cursor); cursor = _advanceUleb(data, cursor);
      final directMethods = readUleb(cursor); cursor = _advanceUleb(data, cursor);
      final virtualMethods = readUleb(cursor); cursor = _advanceUleb(data, cursor);
      if (staticFields + instanceFields > 2000000 ||
          directMethods + virtualMethods > methodCount) {
        throw const FormatException('DEX class_data item count is invalid');
      }

      for (var i = 0; i < staticFields + instanceFields; i++) {
        readUleb(cursor); cursor = _advanceUleb(data, cursor);
        readUleb(cursor); cursor = _advanceUleb(data, cursor);
      }

      for (final methodCount in [directMethods, virtualMethods]) {
        var methodIndex = 0;
        for (var i = 0; i < methodCount; i++) {
          final diff = readUleb(cursor); cursor = _advanceUleb(data, cursor);
          methodIndex += diff;
          readUleb(cursor); cursor = _advanceUleb(data, cursor); // access_flags
          readUleb(cursor); cursor = _advanceUleb(data, cursor); // code_off
          if (methodIndex < 0 || methodIndex >= methodSymbols.length) {
            throw const FormatException('DEX class_data method index is invalid');
          }
          declaredMethodSymbols.add(methodSymbols[methodIndex]);
        }
      }
    }

    return AndroidDexInspection(
      stringCount: stringCount,
      classCount: classCount,
      strings: List.unmodifiable(strings),
      typeDescriptors: List.unmodifiable(typeDescriptors),
      classDescriptors: List.unmodifiable(classDescriptors),
      superDescriptors: List.unmodifiable(superDescriptors),
      methodSymbols: List.unmodifiable(methodSymbols),
      declaredMethodSymbols: List.unmodifiable(declaredMethodSymbols),
    );
  }
}
