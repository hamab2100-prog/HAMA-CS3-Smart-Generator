import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/main.dart';

void main() {
  testWidgets('home screen exposes the two separate APK actions', (tester) async {
    await tester.pumpWidget(const HamaApp());

    expect(find.text('HAMA CS3'), findsOneWidget);
    expect(find.text('رفع تطبيق APK'), findsOneWidget);
    expect(find.text('بدء تحليل التطبيق'), findsOneWidget);
    expect(find.text('نتائج التحليل'), findsOneWidget);
  });
}
