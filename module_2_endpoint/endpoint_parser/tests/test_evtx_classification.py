import unittest

from endpoint_parser.parsers import evtx_parser


class TestEvtxClassification(unittest.TestCase):

    def classify(self, event_id, provider, channel):
        return evtx_parser.classify_event(
            event_id,
            {
                "EventId": str(event_id),
                "Provider": provider,
                "Channel": channel
            },
            "evtxecmd"
        )

    def test_non_sysmon_event_id_one_is_system(self):
        self.assertEqual(
            self.classify(
                1,
                "Microsoft-Windows-Kernel-General",
                "System"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_non_sysmon_event_id_three_is_not_network(self):
        self.assertEqual(
            self.classify(
                3,
                "VMware",
                "Application"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_security_4688_is_process_creation(self):
        self.assertEqual(
            self.classify(
                4688,
                "Microsoft-Windows-Security-Auditing",
                "Security"
            ),
            (
                "process",
                "process_created",
                "direct_event"
            )
        )

    def test_sysmon_event_id_one_is_process_creation(self):
        self.assertEqual(
            self.classify(
                1,
                "Microsoft-Windows-Sysmon",
                "Microsoft-Windows-Sysmon/Operational"
            ),
            (
                "process",
                "process_created",
                "direct_event"
            )
        )

    def test_sysmon_event_id_three_is_network(self):
        self.assertEqual(
            self.classify(
                3,
                "Microsoft-Windows-Sysmon",
                "Microsoft-Windows-Sysmon/Operational"
            ),
            (
                "network",
                "network_connection_observed",
                "direct_event"
            )
        )

    def test_non_security_4688_is_system(self):
        self.assertEqual(
            self.classify(
                4688,
                "Microsoft-Windows-Kernel-General",
                "System"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_sysmon_provider_wrong_channel_is_system(self):
        self.assertEqual(
            self.classify(
                1,
                "Microsoft-Windows-Sysmon",
                "System"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_sysmon_channel_wrong_provider_is_system(self):
        self.assertEqual(
            self.classify(
                1,
                "Microsoft-Windows-Kernel-General",
                "Microsoft-Windows-Sysmon/Operational"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_security_provider_wrong_channel_is_system(self):
        self.assertEqual(
            self.classify(
                4688,
                "Microsoft-Windows-Security-Auditing",
                "System"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_security_channel_wrong_provider_is_system(self):
        self.assertEqual(
            self.classify(
                4688,
                "Microsoft-Windows-Kernel-General",
                "Security"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_sysmon_event_id_three_wrong_channel_is_system(self):
        self.assertEqual(
            self.classify(
                3,
                "Microsoft-Windows-Sysmon",
                "Security"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_security_event_id_4688_sysmon_channel_is_system(self):
        self.assertEqual(
            self.classify(
                4688,
                "Microsoft-Windows-Sysmon",
                "Microsoft-Windows-Sysmon/Operational"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

    def test_missing_provider_or_channel_is_system(self):
        self.assertEqual(
            self.classify(
                1,
                "Microsoft-Windows-Sysmon",
                ""
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

        self.assertEqual(
            self.classify(
                1,
                "",
                "Microsoft-Windows-Sysmon/Operational"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

        self.assertEqual(
            self.classify(
                4688,
                "Microsoft-Windows-Security-Auditing",
                ""
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )

        self.assertEqual(
            self.classify(
                4688,
                "",
                "Security"
            ),
            (
                "system",
                "evtx_event_observed",
                "direct_event"
            )
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
