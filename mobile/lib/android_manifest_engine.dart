import 'dart:convert';
import 'dart:typed_data';

/// Decodes the public Android binary XML string pool and manifest start tags.
/// Unsupported or malformed chunks are rejected; no app code is executed.
class AndroidManifestInspection {
  const AndroidManifestInspection({
    required this.packageName,
    required this.versionCode,
    required this.versionName,
    required this.permissions,
    required this.applicationLabel,
    required this.activities,
  });

  final String? packageName;
  final String? versionCode;
  final String? versionName;
  final List<String> permissions;
  final String? applicationLabel;
  final List<String> activities;
}

class AndroidManifestEngine {
  static const int _xml = 0x0003;
  static const int _stringPool = 0x0001;
  static const int _startElement = 0x0102;
  static const int _utf8Flag = 0x00000100;
  static const int _noIndex = 0xffffffff;

  static AndroidManifestInspection inspect(Uint8List bytes) {
    if (bytes.length < 8) throw const FormatException('AXML header truncated');
    final data = ByteData.sublistView(bytes);
    int u16(int offset) {
      if (offset < 0 || offset + 2 > bytes.length) {
        throw const FormatException('AXML offset out of bounds');
      }
      return data.getUint16(offset, Endian.little);
    }
    int u32(int offset) {
      if (offset < 0 || offset + 4 > bytes.length) {
        throw const FormatException('AXML offset out of bounds');
      }
      return data.getUint32(offset, Endian.little);
    }

    if (u16(0) != _xml) throw const FormatException('Not Android binary XML');
    final declaredSize = u32(4);
    if (declaredSize != bytes.length) {
      throw const FormatException('AXML size mismatch');
    }

    List<String> strings = const [];
    String? packageName, versionCode, versionName, applicationLabel;
    final permissions = <String>{};
    final activities = <String>{};
    var offset = u16(2);
    while (offset < bytes.length) {
      if (offset + 8 > bytes.length) {
        throw const FormatException('AXML chunk header truncated');
      }
      final type = u16(offset);
      final headerSize = u16(offset + 2);
      final chunkSize = u32(offset + 4);
      if (headerSize < 8 || chunkSize < headerSize ||
          offset + chunkSize > bytes.length) {
        throw const FormatException('AXML chunk size invalid');
      }

      if (type == _stringPool) {
        if (headerSize < 28) throw const FormatException('String pool header invalid');
        final count = u32(offset + 8);
        final flags = u32(offset + 16);
        final stringsStart = u32(offset + 20);
        if (count > 100000 || offset + headerSize + count * 4 > offset + chunkSize ||
            stringsStart >= chunkSize) {
          throw const FormatException('String pool bounds invalid');
        }
        final utf8Mode = (flags & _utf8Flag) != 0;
        final decoded = <String>[];
        for (var i = 0; i < count; i++) {
          final relative = u32(offset + headerSize + i * 4);
          var cursor = offset + stringsStart + relative;
          if (cursor < offset || cursor >= offset + chunkSize) {
            throw const FormatException('String offset invalid');
          }
          if (utf8Mode) {
            cursor = _skipLength8(bytes, cursor, offset + chunkSize);
            final byteLength = _readLength8(bytes, cursor, offset + chunkSize);
            cursor += _length8Size(bytes[cursor]);
            if (cursor + byteLength >= offset + chunkSize ||
                bytes[cursor + byteLength] != 0) {
              throw const FormatException('UTF-8 string bounds invalid');
            }
            decoded.add(utf8.decode(bytes.sublist(cursor, cursor + byteLength),
                allowMalformed: true));
          } else {
            final charLength = _readLength16(data, cursor, offset + chunkSize);
            cursor += _length16Size(u16(cursor));
            final byteLength = charLength * 2;
            if (cursor + byteLength + 2 > offset + chunkSize) {
              throw const FormatException('UTF-16 string bounds invalid');
            }
            decoded.add(String.fromCharCodes(List.generate(
              charLength, (i) => u16(cursor + i * 2))));
          }
        }
        strings = decoded;
      } else if (type == _startElement) {
        if (strings.isEmpty || headerSize < 16 || chunkSize < 36) {
          throw const FormatException('Start element before valid string pool');
        }
        final extension = offset + 16;
        final nameIndex = u32(extension + 4);
        final attributeStart = u16(extension + 8);
        final attributeSize = u16(extension + 10);
        final attributeCount = u16(extension + 12);
        if (nameIndex >= strings.length || attributeSize < 20 ||
            attributeCount > 10000) {
          throw const FormatException('Start element attributes invalid');
        }
        final element = strings[nameIndex];
        final attributesOffset = extension + attributeStart;
        if (attributesOffset + attributeCount * attributeSize > offset + chunkSize) {
          throw const FormatException('Attribute table out of bounds');
        }
        final attributes = <String, String>{};
        for (var i = 0; i < attributeCount; i++) {
          final attr = attributesOffset + i * attributeSize;
          final attrNameIndex = u32(attr + 4);
          final rawValue = u32(attr + 8);
          final valueType = bytes[attr + 15];
          final valueData = u32(attr + 16);
          if (attrNameIndex >= strings.length) {
            throw const FormatException('Attribute name index invalid');
          }
          final attrName = strings[attrNameIndex];
          String? value;
          if (rawValue != _noIndex) {
            if (rawValue >= strings.length) {
              throw const FormatException('Raw attribute string index invalid');
            }
            value = strings[rawValue];
          } else if (valueType == 0x03) {
            if (valueData >= strings.length) {
              throw const FormatException('Typed attribute string index invalid');
            }
            value = strings[valueData];
          } else if (valueType == 0x10 || valueType == 0x11) {
            value = valueData.toString();
          }
          if (value != null) attributes[attrName] = value;
        }
        if (element == 'manifest') {
          packageName = attributes['package'];
          versionCode = attributes['versionCode'];
          versionName = attributes['versionName'];
        } else if (element == 'uses-permission' ||
            element == 'uses-permission-sdk-23') {
          final permission = attributes['name'];
          if (permission != null) permissions.add(permission);
        } else if (element == 'application') {
          applicationLabel = attributes['label'];
        } else if (element == 'activity' || element == 'activity-alias') {
          final name = attributes['name'];
          if (name != null) activities.add(name);
        }
      }
      offset += chunkSize;
    }

    return AndroidManifestInspection(
      packageName: packageName,
      versionCode: versionCode,
      versionName: versionName,
      permissions: List.unmodifiable(permissions.toList()..sort()),
      applicationLabel: applicationLabel,
      activities: List.unmodifiable(activities.toList()..sort()),
    );
  }

  static int _readLength8(List<int> bytes, int offset, int end) {
    if (offset >= end) throw const FormatException('String length truncated');
    final first = bytes[offset];
    if ((first & 0x80) == 0) return first;
    if (offset + 1 >= end) throw const FormatException('String length truncated');
    return ((first & 0x7f) << 8) | bytes[offset + 1];
  }

  static int _length8Size(int first) => (first & 0x80) == 0 ? 1 : 2;
  static int _skipLength8(List<int> bytes, int offset, int end) {
    final length = _readLength8(bytes, offset, end);
    return offset + _length8Size(bytes[offset]);
  }

  static int _readLength16(ByteData data, int offset, int end) {
    if (offset + 2 > end) throw const FormatException('UTF-16 length truncated');
    final first = data.getUint16(offset, Endian.little);
    if ((first & 0x8000) == 0) return first;
    if (offset + 4 > end) throw const FormatException('UTF-16 length truncated');
    return ((first & 0x7fff) << 16) |
        data.getUint16(offset + 2, Endian.little);
  }

  static int _length16Size(int first) => (first & 0x8000) == 0 ? 2 : 4;
}
