// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

interface IBalanceOf {
    function balanceOf(address who) external view returns (uint256);
}

interface IVaultRules {
    function proxiableUUID() external view returns (bytes32);
}

/// The working vault of the token bridge. One vault holds every token the bridge carries.
///
/// A token is carried once `threshold` of the signers enable it. Enabling fixes, for good,
/// which ZCrypt asset the token backs, how many token units one unit of that asset stands
/// for, the working balance kept here and the most that may be locked for payouts in a day.
/// Each token has its own books: nothing about one token can spend another.
///
/// A token leaves in two ways only. A hashlocked payout that `threshold` of the signers
/// approved: the receiver collects it by showing the preimage, which is the same secret that
/// burns the coins on ZCrypt, so the payout and the burn settle together or not at all. And
/// `skim`, which moves whatever is above the working balance to the reserve, an address fixed
/// at deployment that people (not servers) control.
///
/// This contract is the rules. The vault people use is a `VaultProxy` that holds the tokens
/// and the records and runs these rules; the admin (the reserve) can point it at new rules
/// with `upgradeTo`. New rules must keep every storage variable below in the same order and
/// only add new ones after the last.
contract BridgeVault {
    // keccak256("eip1967.proxy.implementation") - 1, the slot the proxy keeps the rules in.
    bytes32 private constant RULES_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant PAYOUT_TAG = keccak256("ZC-BRIDGE-VAULT-PAYOUT-v2");
    bytes32 private constant ROTATE_TAG = keccak256("ZC-BRIDGE-VAULT-ROTATE-v2");
    bytes32 private constant PAUSE_TAG = keccak256("ZC-BRIDGE-VAULT-PAUSE-v2");
    bytes32 private constant UNPAUSE_TAG = keccak256("ZC-BRIDGE-VAULT-UNPAUSE-v2");
    bytes32 private constant ENABLE_TAG = keccak256("ZC-BRIDGE-VAULT-ENABLE-v2");
    bytes32 private constant TERMS_TAG = keccak256("ZC-BRIDGE-VAULT-TERMS-v2");
    /// How far ahead new terms may be dated: about a year of blocks. Terms only ever move
    /// forward, so one entry dated at the end of time would block every later change.
    uint256 private constant MAX_TERMS_AHEAD = 2_600_000;
    uint256 private constant SECP_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    enum State { None, Locked, Claimed, Cancelled }

    struct Payout {
        bytes32 hashlock;
        address token;
        address to;
        uint256 amount;
        uint64 expiry;
        State state;
        uint64 day; // the day whose limit this payout counts against
    }

    struct Token {
        uint64 assetId; // the ZCrypt asset this token backs
        uint64 enabledAt; // block the token was enabled in; 0 means not carried
        uint256 unit; // token units behind one unit of the asset
        uint256 hotCap; // working balance kept here for payouts
        uint256 dailyLimit; // most that may be locked for payouts in one day
        uint256 reserved; // locked for payouts that are not collected yet
        uint256 paidOut;
    }

    /// What the signers approve when they enable a token.
    struct TokenSetup {
        address token;
        uint64 assetId;
        uint256 unit;
        uint256 hotCap;
        uint256 dailyLimit;
        uint64 minAmount;
        uint64 mintFee;
        uint64 redeemFee;
    }

    /// The smallest amount and the fees of a token, in units of its ZCrypt asset, for
    /// deposits in Ethereum blocks from `fromBlock` on.
    struct Terms {
        uint64 fromBlock;
        uint64 minAmount;
        uint64 mintFee;
        uint64 redeemFee;
    }

    address public reserve;

    uint256 public threshold;
    address[] public signers;
    /// Signer set number. Every signature names it, so approvals die with the set that made them.
    uint256 public epoch;
    mapping(uint256 => mapping(address => uint256)) private signerNumber; // epoch => signer => 1-based

    mapping(address => Token) public tokens;
    address[] public tokenList;
    mapping(uint64 => address) public tokenOfAsset;
    mapping(address => Terms[]) private termsOf;

    /// Paused tokens. The zero address stands for every token at once.
    mapping(address => bool) public paused;
    mapping(address => uint256) public pauseCount;

    mapping(bytes32 => Payout) public payouts; // keyed by the ZCrypt escrow id
    mapping(address => mapping(uint256 => uint256)) public lockedOnDay;

    /// The address the admin has named to take over. It becomes the admin when it accepts.
    address public pendingAdmin;

    event TokenEnabled(address indexed token, uint64 assetId, uint256 unit, uint256 hotCap, uint256 dailyLimit);
    event TermsSet(address indexed token, uint64 fromBlock, uint64 minAmount, uint64 mintFee, uint64 redeemFee);
    event PayoutLocked(
        bytes32 indexed escrowId, address indexed token, bytes32 hashlock, address to, uint256 amount, uint64 expiry
    );
    event PayoutClaimed(bytes32 indexed escrowId, bytes32 preimage);
    event PayoutCancelled(bytes32 indexed escrowId);
    event Skimmed(address indexed token, uint256 amount);
    event Upgraded(address indexed implementation);
    event AdminNamed(address indexed newAdmin);
    event AdminChanged(address indexed oldAdmin, address indexed newAdmin);
    event AdminWithdrawn(address indexed token, uint256 amount);
    event LimitsSet(address indexed token, uint256 hotCap, uint256 dailyLimit);
    event SignersRotated(uint256 indexed epoch, address[] signers, uint256 threshold);
    event Paused(address indexed token, address indexed by);
    event Unpaused(address indexed token);

    /// The rules contract itself is never a vault: this closes its own `initialize`.
    constructor() {
        reserve = address(this);
    }

    /// Set the vault up. Runs once, from the proxy's constructor.
    function initialize(address[] calldata signers_, uint256 threshold_, address reserve_) external {
        require(reserve == address(0), "already set up");
        require(reserve_ != address(0) && reserve_ != address(this), "bad address");
        reserve = reserve_;
        _setSigners(signers_, threshold_);
    }

    // ---- the admin

    /// Hand the vault to a new admin, who is also the new reserve. Only the admin may name
    /// one, and the new address must accept before anything changes: an address nobody
    /// holds the key of (a typing mistake) can therefore never become the admin. Naming the
    /// zero address withdraws an offer.
    function changeAdmin(address newAdmin) external {
        require(msg.sender == reserve, "only the admin");
        require(newAdmin != address(this) && newAdmin != reserve, "bad address");
        pendingAdmin = newAdmin;
        emit AdminNamed(newAdmin);
    }

    function acceptAdmin() external {
        require(msg.sender == pendingAdmin && msg.sender != address(0), "not the named admin");
        emit AdminChanged(reserve, msg.sender);
        reserve = msg.sender;
        pendingAdmin = address(0);
    }

    // ---- upgrades

    /// Says this contract is vault rules, so the vault cannot be pointed at something that
    /// could never be upgraded again.
    function proxiableUUID() external pure returns (bytes32) {
        return RULES_SLOT;
    }

    /// The rules contract the vault runs now.
    function implementation() external view returns (address rules) {
        assembly {
            rules := sload(RULES_SLOT)
        }
    }

    /// Replace the rules. Only the admin (the reserve), and at once.
    function upgradeTo(address newRules) external {
        require(msg.sender == reserve, "only the admin");
        require(IVaultRules(newRules).proxiableUUID() == RULES_SLOT, "not vault rules");
        assembly {
            sstore(RULES_SLOT, newRules)
        }
        emit Upgraded(newRules);
    }

    function signerCount() external view returns (uint256) {
        return signers.length;
    }

    function tokenCount() external view returns (uint256) {
        return tokenList.length;
    }

    function enabled(address token) public view returns (bool) {
        return tokens[token].enabledAt != 0;
    }

    function _setSigners(address[] memory signers_, uint256 threshold_) private {
        require(threshold_ > 0 && threshold_ <= signers_.length && signers_.length <= 32, "bad threshold");
        delete signers;
        for (uint256 i = 0; i < signers_.length; i++) {
            address s = signers_[i];
            require(s != address(0) && signerNumber[epoch][s] == 0, "bad signer");
            signerNumber[epoch][s] = i + 1;
            signers.push(s);
        }
        threshold = threshold_;
    }

    // ---- what the signers sign. Each digest names this chain, this vault and the signer set.

    function _digest(bytes32 tag, bytes32 what) private view returns (bytes32) {
        return keccak256(abi.encode(tag, block.chainid, address(this), epoch, what));
    }

    function payoutDigest(bytes32 escrowId, address token, bytes32 hashlock, address to, uint256 amount, uint64 expiry)
        public
        view
        returns (bytes32)
    {
        return _digest(PAYOUT_TAG, keccak256(abi.encode(escrowId, token, hashlock, to, amount, expiry)));
    }

    function rotateDigest(address[] calldata newSigners, uint256 newThreshold) public view returns (bytes32) {
        return _digest(ROTATE_TAG, keccak256(abi.encode(keccak256(abi.encode(newSigners)), newThreshold)));
    }

    function pauseDigest(address token) public view returns (bytes32) {
        return _digest(PAUSE_TAG, keccak256(abi.encode(token, pauseCount[token])));
    }

    function unpauseDigest(address token) public view returns (bytes32) {
        return _digest(UNPAUSE_TAG, keccak256(abi.encode(token, pauseCount[token])));
    }

    function enableDigest(TokenSetup calldata s) public view returns (bytes32) {
        return _digest(ENABLE_TAG, keccak256(abi.encode(s)));
    }

    function termsDigest(address token, uint64 fromBlock, uint64 minAmount, uint64 mintFee, uint64 redeemFee)
        public
        view
        returns (bytes32)
    {
        return _digest(TERMS_TAG, keccak256(abi.encode(token, fromBlock, minAmount, mintFee, redeemFee)));
    }

    // ---- tokens

    /// Start carrying a token. A token is enabled once. Its terms change with the signers'
    /// approval (`setTerms`); its two limits change only by the admin (`setLimits`), so
    /// stolen signer keys cannot raise them.
    function enableToken(TokenSetup calldata s, bytes calldata sigs) external {
        require(s.token != address(0) && s.token != address(this) && s.token.code.length > 0, "bad token");
        require(tokens[s.token].enabledAt == 0, "token already enabled");
        require(tokenOfAsset[s.assetId] == address(0), "asset already backed by a token");
        require(s.unit > 0, "bad unit");
        require(_countSigners(enableDigest(s), sigs) >= threshold, "not enough signatures");
        Token storage t = tokens[s.token];
        t.assetId = s.assetId;
        t.enabledAt = uint64(block.number);
        t.unit = s.unit;
        t.hotCap = s.hotCap;
        t.dailyLimit = s.dailyLimit;
        tokenOfAsset[s.assetId] = s.token;
        tokenList.push(s.token);
        emit TokenEnabled(s.token, s.assetId, s.unit, s.hotCap, s.dailyLimit);
        _pushTerms(s.token, uint64(block.number), s.minAmount, s.mintFee, s.redeemFee);
    }

    /// New minimum and fees for a token, from a block that has not happened yet. The terms
    /// of a deposit are the ones in force in its own block, so they never change afterwards.
    function setTerms(
        address token,
        uint64 fromBlock,
        uint64 minAmount,
        uint64 mintFee,
        uint64 redeemFee,
        bytes calldata sigs
    ) external {
        require(enabled(token), "token not enabled");
        require(fromBlock > block.number, "terms must start in a later block");
        require(fromBlock <= block.number + MAX_TERMS_AHEAD, "terms start too far ahead");
        require(
            _countSigners(termsDigest(token, fromBlock, minAmount, mintFee, redeemFee), sigs) >= threshold,
            "not enough signatures"
        );
        _pushTerms(token, fromBlock, minAmount, mintFee, redeemFee);
    }

    function _pushTerms(address token, uint64 fromBlock, uint64 minAmount, uint64 mintFee, uint64 redeemFee) private {
        Terms[] storage list = termsOf[token];
        require(list.length == 0 || fromBlock > list[list.length - 1].fromBlock, "terms must start after the last ones");
        require(minAmount > mintFee && minAmount > redeemFee, "the minimum must be above both fees");
        list.push(Terms(fromBlock, minAmount, mintFee, redeemFee));
        emit TermsSet(token, fromBlock, minAmount, mintFee, redeemFee);
    }

    /// The terms of `token` in force in Ethereum block `blockNumber`.
    function termsAt(address token, uint256 blockNumber)
        external
        view
        returns (uint64 minAmount, uint64 mintFee, uint64 redeemFee)
    {
        Terms[] storage list = termsOf[token];
        for (uint256 i = list.length; i > 0; i--) {
            Terms storage t = list[i - 1];
            if (t.fromBlock <= blockNumber) return (t.minAmount, t.mintFee, t.redeemFee);
        }
        revert("no terms in that block");
    }

    // ---- payouts

    /// Reserve `amount` of `token` for `to`. `sigs` is 65-byte signatures (r, s, v) back to back.
    function lockPayout(
        bytes32 escrowId,
        address token,
        bytes32 hashlock,
        address to,
        uint256 amount,
        uint64 expiry,
        bytes calldata sigs
    ) external {
        require(!paused[address(0)] && !paused[token], "paused");
        require(enabled(token), "token not enabled");
        require(payouts[escrowId].state == State.None, "escrow already used");
        // Tokens paid to the token's own contract are gone for good.
        require(to != address(0) && to != address(this) && to != token, "bad receiver");
        require(amount > 0, "zero amount");
        require(expiry > block.timestamp, "already expired");
        require(
            _countSigners(payoutDigest(escrowId, token, hashlock, to, amount, expiry), sigs) >= threshold,
            "not enough signatures"
        );
        uint64 day = _reserve(token, amount);
        payouts[escrowId] = Payout(hashlock, token, to, amount, expiry, State.Locked, day);
        emit PayoutLocked(escrowId, token, hashlock, to, amount, expiry);
    }

    function _reserve(address token, uint256 amount) private returns (uint64) {
        Token storage t = tokens[token];
        uint256 day = block.timestamp / 1 days;
        lockedOnDay[token][day] += amount;
        require(lockedOnDay[token][day] <= t.dailyLimit, "daily limit reached");
        t.reserved += amount;
        require(IBalanceOf(token).balanceOf(address(this)) >= t.reserved, "not enough of the token in the vault");
        return uint64(day);
    }

    /// Anyone may submit the preimage; the payout can only go to the address fixed at lock time.
    /// Collecting is never paused: a receiver who was promised a payout can always take it.
    function claim(bytes32 escrowId, bytes32 preimage) external {
        Payout storage p = payouts[escrowId];
        require(p.state == State.Locked, "not locked");
        require(block.timestamp < p.expiry, "expired");
        require(sha256(abi.encodePacked(preimage)) == p.hashlock, "wrong preimage");
        p.state = State.Claimed;
        Token storage t = tokens[p.token];
        t.reserved -= p.amount;
        t.paidOut += p.amount;
        emit PayoutClaimed(escrowId, preimage);
        _send(p.token, p.to, p.amount);
    }

    /// After the expiry an uncollected payout goes back to the pool.
    function cancel(bytes32 escrowId) external {
        Payout storage p = payouts[escrowId];
        require(p.state == State.Locked, "not locked");
        require(block.timestamp >= p.expiry, "not expired");
        p.state = State.Cancelled;
        tokens[p.token].reserved -= p.amount;
        // Nothing left the vault, so the payout no longer counts against its day. Without
        // this, redeems that are locked and never collected would use up the limit for free.
        lockedOnDay[p.token][p.day] -= p.amount;
        emit PayoutCancelled(escrowId);
    }

    /// Move everything above a token's working balance to the reserve. Anyone may call it.
    /// A token the bridge does not carry has no working balance, so all of it goes.
    function skim(address token) external returns (uint256 amount) {
        Token storage t = tokens[token];
        uint256 free = IBalanceOf(token).balanceOf(address(this)) - t.reserved;
        require(free > t.hotCap, "nothing to skim");
        amount = free - t.hotCap;
        emit Skimmed(token, amount);
        _send(token, reserve, amount);
    }

    /// The admin of the vault is the reserve: the address people (not servers) control. It
    /// alone may take a token out of the vault, working balance included, and only to itself.
    /// What is already locked for a payout stays, so a receiver who was promised a payout
    /// can still collect it. Works for any token, carried or not, and while paused.
    function adminWithdraw(address token, uint256 amount) external {
        require(msg.sender == reserve, "only the admin");
        uint256 free = IBalanceOf(token).balanceOf(address(this)) - tokens[token].reserved;
        require(amount > 0 && amount <= free, "more than the vault holds free");
        emit AdminWithdrawn(token, amount);
        _send(token, reserve, amount);
    }

    /// New working balance and daily limit for a carried token, by the admin alone and in
    /// force at once. The signers have no say here: the limits are what bounds the loss when
    /// signer keys are stolen. Payouts already locked stay as they are; a lower daily limit
    /// only stops new ones for the rest of the day.
    function setLimits(address token, uint256 hotCap, uint256 dailyLimit) external {
        require(msg.sender == reserve, "only the admin");
        Token storage t = tokens[token];
        require(t.enabledAt != 0, "token not enabled");
        t.hotCap = hotCap;
        t.dailyLimit = dailyLimit;
        emit LimitsSet(token, hotCap, dailyLimit);
    }

    // ---- signer set and pause

    /// Replace the signer set. Approved by the current set; old approvals stop working.
    function rotateSigners(address[] calldata newSigners, uint256 newThreshold, bytes calldata sigs) external {
        require(_countSigners(rotateDigest(newSigners, newThreshold), sigs) >= threshold, "not enough signatures");
        epoch += 1;
        _setSigners(newSigners, newThreshold);
        emit SignersRotated(epoch, newSigners, newThreshold);
    }

    /// One signer is enough to stop new payouts of one token, or of all of them (`token` zero).
    function pause(address token, bytes calldata sig) external {
        require(!paused[token], "already paused");
        require(sig.length == 65 && _countSigners(pauseDigest(token), sig) == 1, "not a signer");
        paused[token] = true;
        emit Paused(token, msg.sender);
    }

    /// Resuming takes the full threshold.
    function unpause(address token, bytes calldata sigs) external {
        require(paused[token], "not paused");
        require(_countSigners(unpauseDigest(token), sigs) >= threshold, "not enough signatures");
        paused[token] = false;
        pauseCount[token] += 1;
        emit Unpaused(token);
    }

    function _send(address token, address to, uint256 amount) private {
        // 0xa9059cbb is transfer(address,uint256), the same for every ERC-20 token. The call is
        // made by hand because some tokens answer true and others (USDT) answer nothing.
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "transfer failed");
    }

    /// Number of distinct current signers behind `sigs`. Reverts on any signature that is
    /// malformed, repeated or not from a signer.
    function _countSigners(bytes32 digest, bytes calldata sigs) private view returns (uint256 good) {
        require(sigs.length % 65 == 0, "bad signature length");
        uint256 seen;
        for (uint256 i = 0; i < sigs.length; i += 65) {
            bytes32 r = bytes32(sigs[i:i + 32]);
            bytes32 s = bytes32(sigs[i + 32:i + 64]);
            uint8 v = uint8(sigs[i + 64]);
            require(uint256(s) <= SECP_HALF_N && (v == 27 || v == 28), "bad signature");
            uint256 n = signerNumber[epoch][ecrecover(digest, v, r, s)];
            require(n != 0, "not a signer");
            uint256 bit = 1 << n;
            require(seen & bit == 0, "signer used twice");
            seen |= bit;
            good++;
        }
    }
}
