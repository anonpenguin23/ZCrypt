// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

/// The address of the vault. It holds the tokens and every record, and runs each call with
/// the rules contract named in the standard ERC-1967 slot. The rules (`BridgeVault`) can be
/// replaced by the vault's admin through `upgradeTo`, which is part of the rules themselves;
/// this contract has no function of its own.
contract VaultProxy {
    // keccak256("eip1967.proxy.implementation") - 1
    bytes32 private constant RULES_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    event Upgraded(address indexed implementation);

    /// `setup` is the call that sets the vault up (`initialize`), run in the same transaction
    /// so nobody can get in first.
    constructor(address rules, bytes memory setup) {
        require(rules.code.length > 0, "no rules at that address");
        assembly {
            sstore(RULES_SLOT, rules)
        }
        emit Upgraded(rules);
        (bool ok, bytes memory ret) = rules.delegatecall(setup);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    fallback() external payable {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), sload(RULES_SLOT), 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}
