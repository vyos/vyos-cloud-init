# This file is part of cloud-init. See LICENSE file for license information.

from cloudinit.config import cc_vyos
from tests.unittests.helpers import CiTestCase, mock

NETCFG = {
    "version": 2,
    "ethernets": {
        "mgmt": {
            "match": {"macaddress": "00:00:5E:00:53:02"},
            "set-name": "eth0",
            "dhcp4": True,
        },
        "dmz": {
            "match": {"macaddress": "00:00:5e:00:53:00"},
            "set-name": "eth5",
            "addresses": ["198.51.100.1/24"],
        },
        "eth10": {"addresses": ["203.0.113.1/24"]},
    },
    "bonds": {"bond0": {"interfaces": ["dmz", "eth10"]}},
    "vlans": {"vlan100": {"id": 100, "link": "mgmt"}},
}


class TestVyosNetcfgV2(CiTestCase):
    @mock.patch("cloudinit.config.cc_vyos.config_net_v2_vlan")
    @mock.patch("cloudinit.config.cc_vyos.config_net_v2_bond")
    @mock.patch("cloudinit.config.cc_vyos.config_net_v2_ethernet")
    def test_set_name_wins_over_id(self, ethernet, bond, vlan):
        config = mock.Mock()

        cc_vyos.set_config_interfaces_v2(config, NETCFG)

        self.assertEqual(
            ["eth0", "eth5", "eth10"],
            [call.args[1] for call in ethernet.call_args_list],
        )
        self.assertEqual(
            ["eth5", "eth10"], bond.call_args.args[2]["interfaces"]
        )
        self.assertEqual("eth0", vlan.call_args.args[2]["link"])
        # the datasource's own data is left as it came
        self.assertEqual(
            ["dmz", "eth10"], NETCFG["bonds"]["bond0"]["interfaces"]
        )

    @mock.patch("cloudinit.config.cc_vyos.save_store", create=True)
    @mock.patch("cloudinit.config.cc_vyos.load_store", create=True)
    @mock.patch("cloudinit.config.cc_vyos.discover_devices", create=True)
    def test_mapping_records_set_name(self, devices, load, save):
        devices.return_value = [
            {"mac": "00:00:5e:00:53:00", "key": "ID_NET_NAME_SLOT=ens4"},
            {"mac": "00:00:5e:00:53:02", "key": "ID_NET_NAME_SLOT=ens6"},
        ]
        store = {"interfaces": {}, "hardware": {}}
        load.return_value = store
        save.return_value = True

        cc_vyos.record_interface_mapping(NETCFG)

        self.assertEqual(
            {
                "eth0": "ID_NET_NAME_SLOT=ens6",
                "eth5": "ID_NET_NAME_SLOT=ens4",
            },
            store["interfaces"],
        )
        self.assertEqual(
            {"eth0": "00:00:5e:00:53:02", "eth5": "00:00:5e:00:53:00"},
            store["hardware"],
        )
        save.assert_called_once_with(store)


# set-name values VyOS can not give an ethernet card
UNUSABLE_NETCFG = {
    "version": 2,
    "ethernets": {
        "eth1": {
            "match": {"macaddress": "52:54:00:aa:bb:01"},
            "set-name": "lan1",
            "addresses": ["10.0.0.1/24"],
        },
        "guest": {
            "match": {"macaddress": "52:54:00:aa:bb:02"},
            "set-name": "wan",
        },
    },
    "bonds": {"bond0": {"interfaces": ["eth1", "guest"]}},
    "vlans": {
        "v100": {"id": 100, "link": "eth1"},
        "v200": {"id": 200, "link": "guest"},
    },
}


class TestVyosNetcfgV2UnusableName(CiTestCase):
    @mock.patch("cloudinit.config.cc_vyos.config_net_v2_vlan")
    @mock.patch("cloudinit.config.cc_vyos.config_net_v2_bond")
    @mock.patch("cloudinit.config.cc_vyos.config_net_v2_ethernet")
    def test_id_used_when_set_name_unusable(self, ethernet, bond, vlan):
        cc_vyos.set_config_interfaces_v2(mock.Mock(), UNUSABLE_NETCFG)

        self.assertEqual(
            ["eth1"], [call.args[1] for call in ethernet.call_args_list]
        )
        self.assertEqual(["eth1"], bond.call_args.args[2]["interfaces"])
        # v200 sits on an entry with no usable name and is left out
        self.assertEqual(
            [("v100", "eth1")],
            [
                (call.args[1], call.args[2]["link"])
                for call in vlan.call_args_list
            ],
        )

    def test_vlan_over_unknown_parent_is_skipped(self):
        config = mock.Mock()

        cc_vyos.config_net_v2_vlan(
            config, "v100", {"id": 100, "link": "lan1"}
        )

        config.set.assert_not_called()

    @mock.patch("cloudinit.config.cc_vyos.save_store", create=True)
    @mock.patch("cloudinit.config.cc_vyos.load_store", create=True)
    @mock.patch("cloudinit.config.cc_vyos.discover_devices", create=True)
    def test_mapping_skips_unusable_name(self, devices, load, save):
        devices.return_value = [
            {"mac": "52:54:00:aa:bb:01", "key": "ID_NET_NAME_SLOT=ens4"},
            {"mac": "52:54:00:aa:bb:02", "key": "ID_NET_NAME_SLOT=ens5"},
        ]
        store = {"interfaces": {}, "hardware": {}}
        load.return_value = store
        save.return_value = True

        cc_vyos.record_interface_mapping(UNUSABLE_NETCFG)

        self.assertEqual(
            {"eth1": "ID_NET_NAME_SLOT=ens4"}, store["interfaces"]
        )
        self.assertEqual({"eth1": "52:54:00:aa:bb:01"}, store["hardware"])


class TestVyosNetcfgV2VlanOverId(CiTestCase):
    """A bond or bridge ID is a label too - VyOS names it bondN or brN."""

    def _vifs(self, netcfg):
        config = mock.Mock()
        config.exists.return_value = False
        with mock.patch("cloudinit.config.cc_vyos.config_net_v2_common"):
            cc_vyos.set_config_interfaces_v2(config, netcfg)
        return [
            call.args[0]
            for call in config.set.call_args_list
            if "vif" in call.args[0]
        ]

    def test_vlan_over_bond_id(self):
        netcfg = {
            "version": 2,
            "ethernets": {"eth1": {}},
            "bonds": {"lacp": {"interfaces": ["eth1"]}},
            "vlans": {"v100": {"id": 100, "link": "lacp"}},
        }
        self.assertEqual(
            [["interfaces", "bonding", "bond0", "vif", 100]],
            self._vifs(netcfg),
        )

    def test_vlan_over_bridge_id(self):
        netcfg = {
            "version": 2,
            "ethernets": {"eth1": {}},
            "bridges": {"lanbr": {"interfaces": ["eth1"]}},
            "vlans": {"v100": {"id": 100, "link": "lanbr"}},
        }
        self.assertEqual(
            [["interfaces", "bridge", "br0", "vif", 100]],
            self._vifs(netcfg),
        )
