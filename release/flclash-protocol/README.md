# FlClash protocol cards

Unofficial builds from [FlClash v0.9.7](https://github.com/concord-net/FlClash/tree/d488ab617865816df06690b39a98f5a14c9b7f46), with the upstream license. The patch follows selected members of nested groups to show the active leaf type. A matching AnyTLS prefix is removed only from the title drawn on the card. The full key still identifies selections and delay results.

Apply `git apply /path/to/card.patch` in a checkout of that commit with submodules initialized. Copy `protocol_card_test.dart` into `test/widgets/`. The workflow includes pinned dependencies, tests and packaging commands for Android ARM64 and Windows x64. These builds are independent of official releases. Android uses the upstream development application ID and a temporary build signature. Keep the official app until you have checked your configuration.
