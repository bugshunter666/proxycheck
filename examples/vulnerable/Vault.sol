// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {UUPSUpgradeable} from "openzeppelin-contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @notice A UUPS vault with the four mistakes proxycheck looks for. Every one of
/// them is visible in this file.
contract Vault is UUPSUpgradeable {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;

    /// No initializer modifier: this can be called again after deployment, by
    /// anyone, and the caller becomes the owner.
    function initialize(address newOwner) external {
        owner = newOwner;
    }

    /// The implementation contract behind the proxy is left initialisable: the
    /// constructor does not call _disableInitializers().
    constructor() {}

    /// One key authorises every upgrade, with no delay anywhere.
    function _authorizeUpgrade(address) internal override onlyOwner {}

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    /// No __gap: the next variable added to UUPSUpgradeable or to a base will
    /// land on top of `balances`.
}
