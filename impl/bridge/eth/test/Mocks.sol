// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

import "../BridgeVault.sol";

/// New vault rules, to test an upgrade.
contract VaultV2 is BridgeVault {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// Test stand-in for Tether's USDT with the behaviours that matter to the bridge: transfer
/// returns nothing, an optional fee is taken out of the amount, and a blacklisted address
/// cannot send.
contract MockTether {
    string public constant name = "Tether USD";
    string public constant symbol = "USDT";
    uint8 public constant decimals = 6;
    address public owner = msg.sender;
    uint256 public basisPointsRate;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public isBlackListed;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function setFee(uint256 bps) external {
        basisPointsRate = bps;
    }

    function addBlackList(address who) external {
        isBlackListed[who] = true;
    }

    function approve(address spender, uint256 value) external {
        allowance[msg.sender][spender] = value;
    }

    function transfer(address to, uint256 value) external {
        _move(msg.sender, to, value);
    }

    function transferFrom(address from, address to, uint256 value) external {
        allowance[from][msg.sender] -= value;
        _move(from, to, value);
    }

    function _move(address from, address to, uint256 value) internal virtual {
        require(!isBlackListed[from], "blacklisted");
        uint256 fee = (value * basisPointsRate) / 10000;
        balanceOf[from] -= value;
        balanceOf[to] += value - fee;
        emit Transfer(from, to, value - fee);
        if (fee > 0) {
            balanceOf[owner] += fee;
            emit Transfer(from, owner, fee);
        }
    }
}

/// A token that moves `value` but announces ten times as much.
contract LyingTether is MockTether {
    function _move(address from, address to, uint256 value) internal override {
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value * 10);
    }
}

/// What an attacker deploys: a look-alike token, and a way to emit any event it likes.
contract Faker {
    string public constant name = "Tether USD";
    string public constant symbol = "USDT";
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Swept(bytes32 indexed salt, address indexed from, uint256 amount);
    event PayoutClaimed(bytes32 indexed escrowId, bytes32 preimage);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    function fakeTransfer(address from, address to, uint256 value) external {
        emit Transfer(from, to, value);
    }

    function fakeSwept(bytes32 salt, address from, uint256 amount) external {
        emit Swept(salt, from, amount);
    }

    function fakeClaimed(bytes32 escrowId, bytes32 preimage) external {
        emit PayoutClaimed(escrowId, preimage);
    }
}

/// An ordinary token with 18 decimals whose transfer returns true, as most tokens do.
contract MockDai {
    string public constant name = "Dai Stablecoin";
    string public constant symbol = "DAI";
    uint8 public constant decimals = 18;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}

/// A stand-in for USDC: six decimals, and Circle's spelling of the freeze list.
contract MockUsdc {
    string public constant name = "USD Coin";
    string public constant symbol = "USDC";
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public isBlacklisted;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function blacklist(address who) external {
        isBlacklisted[who] = true;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(!isBlacklisted[msg.sender] && !isBlacklisted[to], "blacklisted");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}
