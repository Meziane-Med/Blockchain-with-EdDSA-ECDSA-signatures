"""Command line for the ARMO blockchain: wallets, a persistent chain, transfers, demo.

Run with NO arguments for a numbered menu (nothing to type but numbers):
    python scripts/cli.py

Typical session:
    python scripts/cli.py wallet new --name alice
    python scripts/cli.py wallet new --name bob --scheme eddsa
    python scripts/cli.py chain init --fund alice.json=100
    python scripts/cli.py send --from alice.json --to bob.json --amount 25
    python scripts/cli.py balance
    python scripts/cli.py chain status
"""

import argparse
import getpass
import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from chain.block import Block  # noqa: E402
from chain.blockchain import Blockchain  # noqa: E402
from chain.transaction import Transaction  # noqa: E402
from chain.wallet import load_wallet, new_wallet, save_wallet  # noqa: E402

DEFAULT_CHAIN = "chain.json"
DEFAULT_DIFFICULTY = 12
SCHEMES = ["ecdsa", "eddsa"]


class CliError(Exception):
    """A user-facing error: printed without a traceback."""


# ---------- helpers ----------

def short(value: str, size: int = 12) -> str:
    """Shorten a long hex string for display."""
    return value if len(value) <= size * 2 else f"{value[:size]}...{value[-4:]}"


def ask_password(args: argparse.Namespace, confirm: bool = False) -> str:
    """Return the password from --password or an interactive prompt."""
    if getattr(args, "password", None):
        return args.password
    password = getpass.getpass("Wallet password: ")
    if confirm and getpass.getpass("Confirm password: ") != password:
        raise CliError("Passwords do not match.")
    if not password:
        raise CliError("Password must not be empty.")
    return password


def open_wallet(path: str, args: argparse.Namespace) -> dict:
    """Decrypt a wallet file, with friendly errors."""
    if not Path(path).exists():
        raise CliError(f"Wallet file not found: {path}")
    try:
        return load_wallet(path, ask_password(args))
    except ValueError as error:
        raise CliError(f"Cannot open {path}: {error}") from None


def resolve_address(target: str, args: argparse.Namespace) -> str:
    """Accept a hex address, a wallet file, or a wallet file with a .address sidecar."""
    path = Path(target)
    if path.exists():
        sidecar = Path(f"{target}.address")
        if sidecar.exists():
            return sidecar.read_text(encoding="utf-8").strip()
        return open_wallet(target, args)["public_key"]
    try:
        bytes.fromhex(target)
    except ValueError:
        raise CliError(f"'{target}' is neither a wallet file nor a hex address.") from None
    return target


def save_chain(chain: Blockchain, path: str) -> None:
    """Write the chain to a JSON file."""
    data = {
        "difficulty_bits": chain.difficulty_bits,
        "genesis_balances": chain.genesis_balances,
        "blocks": [
            {"header": asdict(block), "transactions": [t.to_dict() for t in txs]}
            for block, txs in chain.blocks
        ],
    }
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_chain(path: str) -> Blockchain:
    """Load and re-validate a chain file."""
    if not Path(path).exists():
        raise CliError(f"No chain at {path}. Create one with: chain init --fund WALLET=AMOUNT")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        chain = Blockchain(data["genesis_balances"], difficulty_bits=data["difficulty_bits"])
        chain.blocks = [
            (Block(**entry["header"]), [Transaction(**t) for t in entry["transactions"]])
            for entry in data["blocks"]
        ]
    except (KeyError, TypeError, ValueError) as error:
        raise CliError(f"Chain file {path} is corrupted: {error}") from None
    valid, reason = chain.validate_chain_with_reason()
    if not valid:
        raise CliError(f"Chain file {path} failed validation: {reason}")
    return chain


def balances_of(chain: Blockchain) -> dict[str, int]:
    """Derive balances from genesis and block contents."""
    state = dict(chain.genesis_balances)
    for _, txs in chain.blocks:
        for tx in txs:
            state[tx.sender] = state.get(tx.sender, 0) - tx.amount
            state[tx.recipient] = state.get(tx.recipient, 0) + tx.amount
    return state


def next_nonce(chain: Blockchain, address: str) -> int:
    """Return how many transactions the address has already sent."""
    return sum(tx.sender == address for _, txs in chain.blocks for tx in txs)


# ---------- commands ----------

def cmd_wallet_new(args: argparse.Namespace) -> None:
    """Create an encrypted wallet file."""
    out = Path(args.out or f"{args.name}.json")
    if out.exists() and not args.force:
        raise CliError(f"{out} already exists (use --force to overwrite).")
    password = ask_password(args, confirm=True)
    wallet = new_wallet(args.scheme)
    save_wallet(wallet, out, password)
    Path(f"{out}.address").write_text(wallet["public_key"], encoding="utf-8")
    print(f"Wallet created: {out}  ({args.scheme})")
    print(f"Address: {wallet['public_key']}")
    print("Keep the password safe: the wallet cannot be recovered without it.")


def cmd_wallet_show(args: argparse.Namespace) -> None:
    """Show the scheme and address of a wallet."""
    wallet = open_wallet(args.file, args)
    print(f"Scheme:  {wallet['scheme']}\nAddress: {wallet['public_key']}")


def cmd_chain_init(args: argparse.Namespace) -> None:
    """Create a new chain file with funded genesis accounts."""
    if Path(args.chain).exists() and not args.force:
        raise CliError(f"{args.chain} already exists (use --force to overwrite).")
    genesis: dict[str, int] = {}
    for item in args.fund:
        target, _, amount = item.rpartition("=")
        if not target or not amount.isdigit() or int(amount) <= 0:
            raise CliError(
                f"Bad --fund '{item}'. Use WALLET_OR_ADDRESS=AMOUNT, "
                "e.g. alice.json=100"
            )
        genesis[resolve_address(target, args)] = int(amount)
    chain = Blockchain(genesis, difficulty_bits=args.difficulty)
    save_chain(chain, args.chain)
    print(f"Chain created: {args.chain}  (difficulty {args.difficulty} bits)")
    for address, amount in genesis.items():
        print(f"  {short(address)}  {amount}")


def cmd_chain_status(args: argparse.Namespace) -> None:
    """Summarize the chain and list its blocks."""
    chain = load_chain(args.chain)
    print(
        f"Chain {args.chain}: {len(chain.blocks)} block(s), "
        f"difficulty {chain.difficulty_bits} bits"
    )
    print("Validation: OK")
    for block, txs in chain.blocks:
        print(
            f"  #{block.index}  hash {short(block.hash(), 8)}  "
            f"txs {len(txs)}  pow_nonce {block.pow_nonce}"
        )
        for tx in txs:
            print(
                f"      {short(tx.sender, 6)} -> {short(tx.recipient, 6)}  "
                f"{tx.amount}  ({tx.scheme_type})"
            )


def cmd_balance(args: argparse.Namespace) -> None:
    """Show one balance, or all balances."""
    chain = load_chain(args.chain)
    state = balances_of(chain)
    if args.account:
        address = resolve_address(args.account, args)
        print(f"{short(address)}  {state.get(address, 0)}")
        return
    for address, amount in sorted(state.items(), key=lambda item: -item[1]):
        print(f"{short(address)}  {amount}")


def cmd_send(args: argparse.Namespace) -> None:
    """Sign a transfer and mine it into a new block."""
    if args.amount <= 0:
        raise CliError("Amount must be positive.")
    chain = load_chain(args.chain)
    wallet = open_wallet(args.sender, args)
    recipient = resolve_address(args.to, args)
    sender = wallet["public_key"]
    funds = balances_of(chain).get(sender, 0)
    if funds < args.amount:
        raise CliError(f"Insufficient funds: balance {funds}, trying to send {args.amount}.")
    nonce = next_nonce(chain, sender)
    tx = Transaction(
        sender=sender, recipient=recipient, amount=args.amount,
        account_nonce=nonce, timestamp=len(chain.blocks) + 1, scheme_type=wallet["scheme"],
    )
    tx.sign_with(bytes.fromhex(wallet["private_key"]))
    print("Mining block...", end=" ", flush=True)
    try:
        block = chain.add_block([tx])
    except ValueError as error:
        raise CliError(f"Transaction rejected: {error}") from None
    save_chain(chain, args.chain)
    print(f"done (pow_nonce {block.pow_nonce})")
    print(f"Block #{block.index}  hash {short(block.hash(), 8)}")
    print(
        f"Sent {args.amount}: {short(sender, 6)} -> {short(recipient, 6)}  "
        f"(account nonce {nonce})"
    )
    print(f"New balance: {funds - args.amount}")


def cmd_validate(args: argparse.Namespace) -> None:
    """Re-validate the whole chain."""
    chain = load_chain(args.chain)
    print(
        f"Chain valid: {len(chain.blocks)} block(s) checked "
        "(PoW, Merkle, signatures, nonces, balances)."
    )


def cmd_demo(args: argparse.Namespace) -> None:
    """In-memory demo: two wallets, transfers, validation, replay rejection."""
    alice, bob = new_wallet(args.scheme), new_wallet(args.scheme)
    chain = Blockchain({alice["public_key"]: 100}, difficulty_bits=args.difficulty)
    print(f"Chain started ({args.scheme}, difficulty {args.difficulty} bits)")
    print(f"  alice {short(alice['public_key'])}  balance 100")
    print(f"  bob   {short(bob['public_key'])}  balance 0")
    for nonce in range(args.transfers):
        tx = Transaction(
            sender=alice["public_key"], recipient=bob["public_key"], amount=10,
            account_nonce=nonce, timestamp=nonce + 1, scheme_type=args.scheme,
        )
        tx.sign_with(bytes.fromhex(alice["private_key"]))
        block = chain.add_block([tx])
        print(f"  block #{block.index} mined  hash {short(block.hash(), 8)}")
    state = balances_of(chain)
    print(f"Balances: alice {state[alice['public_key']]}, bob {state[bob['public_key']]}")
    print(f"validate_chain: {chain.validate_chain()}")
    try:
        chain.add_block([chain.blocks[0][1][0]])
    except ValueError as error:
        print(f"Replay of the first transaction rejected: {error}")


# ---------- interactive menu ----------

_password_cache: dict[str, str] = {}


def ask(prompt: str, default: str = "") -> str:
    """Prompt for a line of text, with an optional default."""
    suffix = f" [{default}]" if default else ""
    return input(f"{prompt}{suffix}: ").strip() or default


def ask_number(prompt: str, low: int, high: int, default: int | None = None) -> int:
    """Prompt until the user enters an integer within [low, high]."""
    while True:
        raw = ask(prompt, "" if default is None else str(default))
        if raw.isdigit() and low <= int(raw) <= high:
            return int(raw)
        print(f"  Please enter a number between {low} and {high}.")


def pick_option(title: str, options: list[str]) -> int:
    """Show numbered options and return the chosen index."""
    print(f"\n{title}")
    for number, option in enumerate(options, 1):
        print(f"  {number}) {option}")
    return ask_number("Choice", 1, len(options)) - 1


def list_wallets() -> list[str]:
    """Return wallet files in the current folder (those with an .address sidecar)."""
    return sorted(p.name[: -len(".address")] for p in Path(".").glob("*.json.address"))


def pick_wallet(title: str, allow_address: bool = False) -> str:
    """Let the user choose an existing wallet by number (or paste an address)."""
    wallets = list_wallets()
    options = list(wallets) + (["Paste an address"] if allow_address else [])
    if not options:
        raise CliError("No wallet found in this folder. Create one first (menu option 1).")
    choice = pick_option(title, options)
    return ask("Address (hex)") if choice >= len(wallets) else wallets[choice]


def menu_create_wallet(args: argparse.Namespace) -> None:
    """Menu action: create a wallet."""
    name = ask("Wallet name", "alice")
    scheme = SCHEMES[pick_option("Signature scheme", ["ECDSA (secp256k1)", "EdDSA (Ed25519)"])]
    cmd_wallet_new(
        argparse.Namespace(name=name, out=None, scheme=scheme, force=False, password=None)
    )


def menu_create_chain(args: argparse.Namespace) -> None:
    """Menu action: start a blockchain funded from chosen wallets."""
    if (
        Path(args.chain).exists()
        and ask(f"{args.chain} exists. Overwrite? (y/n)", "n").lower() != "y"
    ):
        return
    fund = []
    while True:
        wallet = pick_wallet("Which wallet should receive starting coins?")
        amount = ask_number("Starting amount", 1, 10**9, 100)
        fund.append(f"{wallet}={amount}")
        if ask("Fund another wallet? (y/n)", "n").lower() != "y":
            break
    difficulty = ask_number(
        "Mining difficulty in bits (higher = slower)", 0, 24, DEFAULT_DIFFICULTY
    )
    cmd_chain_init(
        argparse.Namespace(
            chain=args.chain, fund=fund, difficulty=difficulty, force=True, password=None
        )
    )


def menu_send(args: argparse.Namespace) -> None:
    """Menu action: send coins."""
    sender = pick_wallet("Send FROM which wallet?")
    recipient = pick_wallet("Send TO which wallet?", allow_address=True)
    amount = ask_number("Amount", 1, 10**9)
    password = _password_cache.get(sender) or getpass.getpass(f"Password for {sender}: ")
    cmd_send(
        argparse.Namespace(
            chain=args.chain, sender=sender, to=recipient, amount=amount, password=password
        )
    )
    _password_cache[sender] = password


def menu_balances(args: argparse.Namespace) -> None:
    """Menu action: show all balances."""
    cmd_balance(argparse.Namespace(chain=args.chain, account=None, password=None))


def menu_demo(args: argparse.Namespace) -> None:
    """Menu action: run the demo."""
    scheme = SCHEMES[pick_option("Signature scheme", ["ECDSA (secp256k1)", "EdDSA (Ed25519)"])]
    cmd_demo(argparse.Namespace(scheme=scheme, difficulty=DEFAULT_DIFFICULTY, transfers=3))


def interactive(args: argparse.Namespace) -> int:
    """Numbered menu loop: no commands to remember."""
    actions = [
        ("Create a wallet", menu_create_wallet),
        ("Start a new blockchain", menu_create_chain),
        ("Send coins", menu_send),
        ("Show balances", menu_balances),
        ("Show blocks", lambda a: cmd_chain_status(argparse.Namespace(chain=a.chain))),
        ("Validate the chain", lambda a: cmd_validate(argparse.Namespace(chain=a.chain))),
        ("Run a quick demo", menu_demo),
        ("Exit", None),
    ]
    print("=== ARMO Blockchain (ECDSA / EdDSA) ===")
    while True:
        try:
            choice = pick_option("What do you want to do?", [name for name, _ in actions])
            action = actions[choice][1]
            if action is None:
                print("Bye.")
                return 0
            print()
            action(args)
        except CliError as error:
            print(f"Error: {error}")
        except (KeyboardInterrupt, EOFError):
            print("\nBye.")
            return 0


# ---------- parser ----------

def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="cli.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--chain", default=DEFAULT_CHAIN, help=f"chain file (default {DEFAULT_CHAIN})"
    )
    parser.add_argument(
        "--password",
        help="wallet password (otherwise prompted; avoid on shared shells)",
    )
    top = parser.add_subparsers(dest="cmd", required=True, metavar="COMMAND")  # no command -> menu

    wallet = top.add_parser("wallet", help="create or inspect wallets").add_subparsers(
        dest="sub", required=True, metavar="ACTION"
    )
    new = wallet.add_parser("new", help="create an encrypted wallet")
    new.add_argument("--name", default="wallet", help="wallet name; file is NAME.json")
    new.add_argument("--out", help="explicit output file")
    new.add_argument("--scheme", choices=SCHEMES, default="ecdsa")
    new.add_argument("--force", action="store_true")
    new.set_defaults(func=cmd_wallet_new)
    show = wallet.add_parser("show", help="show a wallet's address")
    show.add_argument("file")
    show.set_defaults(func=cmd_wallet_show)

    chain = top.add_parser("chain", help="create or inspect the chain").add_subparsers(
        dest="sub", required=True, metavar="ACTION"
    )
    init = chain.add_parser("init", help="create a chain with funded accounts")
    init.add_argument("--fund", nargs="+", required=True, metavar="WALLET=AMOUNT")
    init.add_argument("--difficulty", type=int, default=DEFAULT_DIFFICULTY)
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_chain_init)
    chain.add_parser("status", help="list blocks and transactions").set_defaults(
        func=cmd_chain_status
    )
    chain.add_parser("validate", help="re-validate the whole chain").set_defaults(func=cmd_validate)

    bal = top.add_parser("balance", help="show balances")
    bal.add_argument("account", nargs="?", help="wallet file or hex address (default: all)")
    bal.set_defaults(func=cmd_balance)

    send = top.add_parser("send", help="send coins and mine a block")
    send.add_argument("--from", dest="sender", required=True, metavar="WALLET")
    send.add_argument("--to", required=True, metavar="WALLET_OR_ADDRESS")
    send.add_argument("--amount", type=int, required=True)
    send.set_defaults(func=cmd_send)

    demo = top.add_parser("demo", help="one-shot in-memory demo (nothing saved)")
    demo.add_argument("--scheme", choices=SCHEMES, default="ecdsa")
    demo.add_argument("--difficulty", type=int, default=DEFAULT_DIFFICULTY)
    demo.add_argument("--transfers", type=int, default=3)
    demo.set_defaults(func=cmd_demo)
    return parser


def main() -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    if len(sys.argv) == 1:
        return interactive(parser.parse_args(["demo"]))
    args = parser.parse_args()
    try:
        args.func(args)
    except CliError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
