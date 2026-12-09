import unittest

from app.routers import agent as agent_router
from app.routers.agent import get_preferred_physical_ip as pick


class EndpointAddressTests(unittest.TestCase):
    """The address shown for an endpoint is the one it uses for the internet."""

    def test_the_agents_internet_address_wins(self):
        # lenovo was shown as 192.168.160.1, the host side of a virtual network adapter.
        addrs = ["192.168.160.1", "10.250.0.49", "192.168.1.2"]
        self.assertEqual(pick(addrs, "172.18.0.1", "192.168.1.2"), "192.168.1.2")
        self.assertEqual(pick(addrs, "172.18.0.1", "10.250.0.49"), "10.250.0.49")
        self.assertEqual(pick([], "172.18.0.1", "172.18.4.9"), "172.18.4.9")  # a real 172.18/16 LAN

    def test_unusable_internet_addresses_are_ignored(self):
        for bad in (None, "", "garbage", "127.0.0.1", "169.254.10.2", "0.0.0.0", "224.0.0.1"):
            self.assertEqual(pick(["10.0.0.23"], "172.18.0.1", bad), "10.0.0.23", bad)

    def test_older_agents_rank_virtual_host_adapters_last(self):
        self.assertEqual(pick(["192.168.160.1", "192.168.1.23"], "172.18.0.1"), "192.168.1.23")
        self.assertEqual(pick(["192.168.160.1", "10.0.0.23"], "172.18.0.1"), "10.0.0.23")
        self.assertEqual(pick(["192.168.160.1"], "172.18.0.1"), "192.168.160.1")  # nothing better

    def test_payloads_carry_the_internet_address(self):
        enroll = agent_router.EnrollRequest(token="t", hostname="pc", primary_ip="192.168.1.2")
        self.assertEqual(enroll.primary_ip, "192.168.1.2")
        checkin = agent_router.CheckinRequest(agent_id="d", collected_at="2026-12-09T19:10:00Z",
                                              asset={"hostname": "pc", "primary_ip": "10.250.0.49"})
        self.assertEqual(checkin.asset.primary_ip, "10.250.0.49")
        self.assertIsNone(agent_router.EnrollRequest(token="t", hostname="pc").primary_ip)  # older agents


if __name__ == "__main__":
    unittest.main()
