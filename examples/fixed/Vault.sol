// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {UUPSUpgradeable} from "openzeppelin-contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "openzeppelin-contracts-upgradeable/proxy/utils/Initializable.sol";

/// @notice The same vault with each mistake closed: a guarded initializer, the
/// implementation disabled in the constructor, an upgrade delay, and a storage
/// gap reserved for future variables.
contract Vault is Initializable, UUPSUpgradeable {
    address public owner;
    address public guardian;
    uint256 public totalDeposits;
    uint256 public upgradeDelay;
    uint256 public upgradeRequestedAt;
    mapping(address => uint256) public balances;

    /// Reserved so a variable added to a base contract does not collide.
    uint256[44] private __gap;

    constructor() {
        _disableInitializers();
    }

    function initialize(address newOwner, address newGuardian, uint256 delay) external initializer {
        owner = newOwner;
        guardian = newGuardian;
        upgradeDelay = delay;
    }

    function _authorizeUpgrade(address) internal override onlyOwner {
        require(block.timestamp >= upgradeRequestedAt + upgradeDelay, "upgrade delay");
    }

    function requestUpgrade() external onlyOwner {
        upgradeRequestedAt = block.timestamp;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }
}
