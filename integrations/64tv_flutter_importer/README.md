# 64 TV Flutter importer reference package

This Dart package validates and reads the declarative `64tv.cs3` ZIP format.
It does not perform network calls or playback. The host 64 TV app remains
responsible for invoking its own allow-listed REST/M3U adapters and its internal
media player after user consent and session handling.

Run tests:
```sh
dart pub get
dart analyze
dart test
```

Import:
```dart
final plugin = const Cs3PackageImporter().importBytes(packageBytes);
final channels = plugin.catalog.channels;
// Render channels in 64 TV; resolve media only with host-approved adapters.
```
