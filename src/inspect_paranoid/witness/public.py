"""Public tlog-witnesses that configure logs from witness-network.org's lists.

A log is cosigned by these only once it is on a list they pull (`inspect-paranoid tlog onboard`
writes the request). Each entry is from the operator's own about page, checked 2026-11-24; the
add-checkpoint endpoint is `<url>/add-checkpoint`. Witnesses whose endpoint their page does not
state are left out.
"""

from dataclasses import dataclass

from inspect_paranoid.tlog import WitnessKey

TESTING: str = "testing/log-list.1"
STAGING_10QPS: str = "staging/log-list-10qps-4klogs.1"
STAGING_100QPS: str = "staging/log-list-100qps-40klogs.1"
PARTICIPATE: str = "participate (at) lists.witness-network.org"


@dataclass(frozen=True, slots=True)
class PublicWitness:
    operator: str
    vkey: str
    url: str
    lists: tuple[str, ...]
    about: str

    @property
    def spec(self) -> str:
        """`<vkey>@<url>`, as `INSPECT_PARANOID_TLOG_WITNESSES` takes it."""
        return f"{self.vkey}@{self.url}"

    @property
    def key(self) -> WitnessKey:
        return WitnessKey.parse(self.spec)


PUBLIC_WITNESSES: tuple[PublicWitness, ...] = (
    PublicWitness(
        "Mullvad VPN AB",
        "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
        "https://witness.stagemole.eu",
        (TESTING, STAGING_10QPS, STAGING_100QPS),
        "https://witness.stagemole.eu/about",
    ),
    PublicWitness(
        "Geomys",
        "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
        "https://witness.navigli.sunlight.geomys.org",
        (TESTING, STAGING_10QPS, STAGING_100QPS),
        "https://geomys.org/witness/navigli",
    ),
    PublicWitness(
        "Markovian Protocol",
        "markovianprotocol.com/witness+41b8827f+BJKLl8rBYM0oUxSaWh9rjTldTprEpYj/SWVIGgacA9XC",
        "https://witness.markovianprotocol.com",
        (TESTING, STAGING_10QPS, STAGING_100QPS),
        "https://witness.markovianprotocol.com/about",
    ),
    PublicWitness(
        "GDB Security",
        "witness.gdbsecurity.com+a1398f73+BAbIijGonVIk3ikDac+KKlSm1ELHOzcddhjjB6zB4BNf",
        "https://witness.gdbsecurity.com",
        (STAGING_10QPS,),
        "https://witness.gdbsecurity.com/about",
    ),
    PublicWitness(
        "TrustFabric",
        "staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL",
        "https://staging.witness.transparency.goog/ring-any-bells",
        (TESTING, STAGING_10QPS, STAGING_100QPS),
        "https://transparency.dev/witnesses/",
    ),
)


def configuring(log_list: str) -> list[PublicWitness]:
    """The public witnesses that pull `log_list` (`testing/...` or `staging/...`)."""
    return [w for w in PUBLIC_WITNESSES if log_list in w.lists]
