// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

interface IBalance {
    function balanceOf(address who) external view returns (uint256);
}

/// One of these sits behind every deposit address. It holds no key and has one ability:
/// when the factory asks, send its whole balance of one token (or its ETH) to one address.
contract Forwarder {
    address private immutable factory;

    constructor() {
        factory = msg.sender;
    }

    function flush(address token, address to) external {
        require(msg.sender == factory, "only the factory");
        uint256 amount = IBalance(token).balanceOf(address(this));
        if (amount == 0) return;
        // 0xa9059cbb is transfer(address,uint256), the same for every ERC-20 token. The call is
        // made by hand because some tokens answer true and others (USDT) answer nothing.
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "transfer failed");
    }

    function flushEth(address payable to) external {
        require(msg.sender == factory, "only the factory");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok, "send failed");
    }
}

interface IVault {
    function enabled(address token) external view returns (bool);
    function reserve() external view returns (address);
}

/// Gives every ZCrypt recipient an ordinary Ethereum address to pay tokens to. One address
/// takes every token the bridge carries.
///
/// The address is the CREATE2 address of a Forwarder for `salt`, so it is known before
/// anything is deployed and a wallet can show it as a QR code. Every function here may be
/// called by anyone, because none of them lets the caller choose where funds go: a token the
/// vault carries goes to the vault, and anything else goes to the reserve, where people can
/// return it.
contract DepositFactory {
    address public immutable vault;
    bytes32 public immutable forwarderCodeHash;

    event Swept(bytes32 indexed salt, address indexed token, address indexed from, uint256 amount);
    event Rescued(bytes32 indexed salt, address indexed token, uint256 amount);

    constructor(address vault_, address reserve_) {
        require(vault_ != address(0) && reserve_ != address(0), "zero address");
        // One reserve for the whole bridge: a factory cannot be pointed at another vault by mistake.
        require(IVault(vault_).reserve() == reserve_, "not the vault's reserve");
        vault = vault_;
        forwarderCodeHash = keccak256(type(Forwarder).creationCode);
    }

    /// The reserve is the vault's, read each time, so it follows a change of the vault's admin.
    function reserve() public view returns (address) {
        return IVault(vault).reserve();
    }

    function depositAddress(bytes32 salt) public view returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, forwarderCodeHash))))
        );
    }

    function _forwarder(bytes32 salt) private returns (Forwarder f) {
        f = Forwarder(depositAddress(salt));
        if (address(f).code.length == 0) {
            Forwarder made = new Forwarder{salt: salt}();
            require(address(made) == address(f), "address mismatch");
        }
    }

    /// Move a carried token at a deposit address into the vault.
    function sweep(bytes32 salt, address token) external returns (uint256 amount) {
        require(IVault(vault).enabled(token), "the bridge does not carry that token");
        Forwarder f = _forwarder(salt);
        uint256 before = IBalance(token).balanceOf(vault);
        f.flush(token, vault);
        amount = IBalance(token).balanceOf(vault) - before;
        emit Swept(salt, token, address(f), amount);
    }

    /// Move a token the bridge does not carry, sent to a deposit address by mistake, to the reserve.
    function rescue(bytes32 salt, address token) external {
        require(!IVault(vault).enabled(token), "that token is swept, not rescued");
        Forwarder f = _forwarder(salt);
        address to = reserve();
        uint256 before = IBalance(token).balanceOf(to);
        f.flush(token, to);
        emit Rescued(salt, token, IBalance(token).balanceOf(to) - before);
    }

    /// Move a token sent to this factory itself by mistake to the reserve.
    function rescueOwn(address token) external {
        uint256 amount = IBalance(token).balanceOf(address(this));
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, reserve(), amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "transfer failed");
        emit Rescued(bytes32(0), token, amount);
    }

    /// Move ETH sent to a deposit address by mistake to the reserve.
    function rescueEth(bytes32 salt) external {
        Forwarder f = _forwarder(salt);
        uint256 amount = address(f).balance;
        f.flushEth(payable(reserve()));
        emit Rescued(salt, address(0), amount);
    }
}
