# proxycheck

[![test](https://github.com/bugshunter666/proxycheck/actions/workflows/test.yml/badge.svg)](https://github.com/bugshunter666/proxycheck/actions/workflows/test.yml)

Reports the upgradeability mistakes that are visible in Solidity source: an
implementation anyone can initialise, an initializer that can be called twice, an
upgrade authority that is one key with no delay, and a contract with no storage
gap before the next upgrade collides with it.

## Install and run

```bash
pipx install git+https://github.com/bugshunter666/proxycheck
proxycheck contracts/
```

That is the whole install. The PyPI name `proxycheck` belongs to an unrelated package, and this is not published
there. The command is `proxycheck`. Without
installing:

```bash
python3 proxycheck.py contracts/
```

No dependencies. Written for Python 3.8 or newer; run here on 3.10.

## What it prints

Run against the two examples in this repository, one with every mistake and one
with each closed:

```
examples/vulnerable/Vault.sol:14  HIGH  initializer-unguarded
  Vault.initialize() has no initializer modifier, so anyone can call it again and take the contract over
  at: function initialize(address newOwner) external

examples/vulnerable/Vault.sol:20  HIGH  implementation-initialisable
  Vault has an initializer but its constructor does not call _disableInitializers(), so the implementation contract itself can be initialised by anyone
  at: constructor

examples/vulnerable/Vault.sol:23  MEDIUM  upgrade-single-key
  Vault._authorizeUpgrade is gated on a single owner with no delay or multisig named in this file, so one key can replace the implementation
  at: function _authorizeUpgrade(address) internal override onlyOwner

examples/vulnerable/Vault.sol:8  MEDIUM  storage-gap-missing
  Vault is upgradeable, declares 3 state variable(s) and has no __gap, so a variable added to a base contract will collide with this one
  at: address public owner;
```

`--json` for machines, `--strict` to exit 1 on any HIGH, `--quiet` to drop the
footer. The fixed example in `examples/fixed/Vault.sol` produces no findings.

Exit codes: `0` the check ran, `1` a HIGH was found and `--strict` was given, `2` a usage
error, which is the argument parser's default in this build.

## The four checks

1. **`initializer-unguarded`** (HIGH): a function named `initialize*` or `init*`
   with no `initializer` or `reinitializer` modifier. Anyone can call it again,
   after deployment, and set the state it writes.
2. **`implementation-initialisable`** (HIGH): the contract has an initializer but
   its constructor does not call `_disableInitializers()`. The implementation
   contract behind the proxy is then itself initialisable by anyone, which is a
   standard takeover path.
3. **`upgrade-single-key`** (MEDIUM): `_authorizeUpgrade` is gated on `onlyOwner`
   or a direct `msg.sender == owner` check, with no delay and no multisig named
   anywhere in the file. One key can replace the code holding the money.
4. **`storage-gap-missing`** (MEDIUM): an upgradeable contract declares state
   variables and no `__gap`. The next variable added to a base contract lands on
   top of this one's storage.

Two more fire when they apply: `upgrade-unauthenticated` (HIGH) for a public
`upgradeTo` with no access control, and `selfdestruct-in-upgradeable` (MEDIUM).

## What it does not do

It reads source text, and every run says so. It cannot see:

- a multisig or a timelock deployed at an address, so `upgrade-single-key` is a
  question about this file, not a verdict on the deployment
- a guard in a base contract the file does not contain
- an owner or admin set by a deployment script
- whether a proxy's admin is an EOA, which needs the chain, not the source
- storage layout across a real upgrade, which needs the compiled artifacts

A finding is a question to ask about the contract. The tool never calls one a
proven bug.

## In CI

```yaml
- uses: bugshunter666/proxycheck@v1
  with:
    path: contracts/
    strict: "true"
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Nine tests: the vulnerable example must report all four rules, the fixed example
must report nothing, and each rule has a case where it must stay quiet (a guarded
initializer, a delay named in the file, a plain non-upgradeable contract, a
commented-out initializer).

## License

MIT.
