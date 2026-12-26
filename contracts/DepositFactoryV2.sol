// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DepositForwarderV2
/// @notice Chain-agnostic, token-agnostic CREATE2 forwarder for 7MEX.
///         NO token address is hardcoded in initCodeHash — funds of ANY ERC-20 (USDC, USDT, etc.)
///         or native ETH sent on ANY EVM chain (Arbitrum, Base, Optimism, Ethereum, Polygon, BSC)
///         can ONLY ever be forwarded to `treasury`. Permissionless, immutable, zero admin keys.
contract DepositForwarderV2 {
    address public immutable treasury;

    constructor(address _treasury) {
        treasury = _treasury;
    }

    /// @notice Forward 100% of ANY ERC-20 token balance (including non-standard USDT) to `treasury`.
    function sweepToken(address token) external {
        (bool okBal, bytes memory balData) = token.staticcall(
            abi.encodeWithSelector(0x70a08231, address(this))
        );
        require(okBal && balData.length >= 32, "BAL_FAILED");
        uint256 bal = abi.decode(balData, (uint256));
        if (bal > 0) {
            (bool okTx, bytes memory txData) = token.call(
                abi.encodeWithSelector(0xa9059cbb, treasury, bal)
            );
            require(okTx && (txData.length == 0 || abi.decode(txData, (bool))), "TRANSFER_FAILED");
        }
    }

    /// @notice Forward 100% of native ETH (or chain gas coin) to `treasury`.
    function sweepETH() external {
        uint256 bal = address(this).balance;
        if (bal > 0) {
            (bool ok, ) = payable(treasury).call{value: bal}("");
            require(ok, "ETH_FAILED");
        }
    }

    receive() external payable {}
}

/// @title DepositFactoryV2
/// @notice Universal cross-chain CREATE2 deposit factory deployed via 0x4e59b44847b379578588920ca78fbf26c0b4956c.
///         Produces the EXACT same factory & user deposit addresses on every EVM chain so any
///         wrong-chain or wrong-token deposit can be 100% rescued to `treasury`.
contract DepositFactoryV2 {
    address public immutable treasury;
    bytes32 public immutable initCodeHash;

    event Swept(bytes32 indexed salt, address indexed depositAddress, address indexed token);

    constructor(address _treasury) {
        require(_treasury != address(0), "ZERO_TREASURY");
        treasury = _treasury;
        initCodeHash = keccak256(
            abi.encodePacked(type(DepositForwarderV2).creationCode, abi.encode(_treasury))
        );
    }

    /// @notice Deterministically compute the temporary deposit address for any privacy salt.
    function computeAddress(bytes32 salt) public view returns (address) {
        bytes32 hash = keccak256(
            abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)
        );
        return address(uint160(uint256(hash)));
    }

    /// @notice Deploy forwarder on-demand and sweep 100% of `token` (address(0) = native ETH) to `treasury`.
    function sweep(bytes32 salt, address token) public {
        address addr = computeAddress(salt);
        if (addr.code.length == 0) {
            new DepositForwarderV2{salt: salt}(treasury);
        }
        if (token == address(0)) {
            DepositForwarderV2(payable(addr)).sweepETH();
        } else {
            DepositForwarderV2(payable(addr)).sweepToken(token);
        }
        emit Swept(salt, addr, token);
    }

    /// @notice Batch-sweep multiple temporary deposit addresses for `token` in a single tx.
    function sweepBatch(bytes32[] calldata salts, address token) external {
        for (uint256 i = 0; i < salts.length; i++) {
            sweep(salts[i], token);
        }
    }
}
