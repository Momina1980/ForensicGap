import unittest
import build_forensic_timeline
import build_gap_summary
import build_mitre_mapping
import combine_case1
import correlate_case2
import test_correlation


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_correlation)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)

    combine_case1.main()
    correlate_case2.main()
    build_gap_summary.main()
    build_mitre_mapping.main()
    build_forensic_timeline.main()


if __name__ == "__main__":
    main()
