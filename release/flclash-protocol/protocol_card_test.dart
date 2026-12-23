import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/views/proxies/card.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import '../helpers/host_scaffold.dart';
import '../helpers/test_app.dart';
import '../helpers/test_profiles.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const route = Proxy(name: 'AnyTLS · Route', type: 'Selector');
  const selector = Group(
    name: 'AnyTLS · Route',
    type: GroupType.Selector,
    hidden: true,
    now: 'auto',
    all: [Proxy(name: 'auto', type: 'Fallback')],
  );
  const fallback = Group(
    name: 'auto',
    type: GroupType.Fallback,
    hidden: true,
    now: 'primary',
    all: [
      Proxy(name: 'primary', type: 'AnyTLS'),
      Proxy(name: 'secondary', type: 'Trojan'),
    ],
  );

  for (final size in ProxyCardType.values) {
    testWidgets('protocol updates on failover and recovery in ${size.name}', (
      tester,
    ) async {
      final container = ProviderContainer(
        overrides: [profilesProvider.overrideWith(TestProfiles.new)],
      );
      addTearDown(container.dispose);
      globalState.container = container;
      container.read(viewSizeProvider.notifier).value = const Size(900, 600);
      final groups = container.read(groupsProvider.notifier);
      groups.value = [selector, fallback];

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: TestApp(
            homeBuilder: (child) => HostScaffold(body: child),
            child: SizedBox(
              width: 300,
              height: 120,
              child: ProxyCard(
                groupName: 'Main',
                testUrl: 'https://example.com/',
                proxy: route,
                groupType: GroupType.Selector,
                type: size,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('AnyTLS'), findsOneWidget);
      expect(find.text('Selector'), findsNothing);
      expect(find.text('Fallback'), findsNothing);
      groups.value = [selector, fallback.copyWith(now: 'secondary')];
      await tester.pumpAndSettle();
      expect(find.text('Trojan'), findsOneWidget);
      groups.value = [selector, fallback];
      await tester.pumpAndSettle();
      expect(find.text('AnyTLS'), findsOneWidget);
      expect(find.text('Trojan'), findsNothing);
      expect(tester.takeException(), isNull);
    });
  }
}
