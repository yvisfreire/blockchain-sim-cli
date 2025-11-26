package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2b"
)

type BlockType string

const (
	TypeOpen    BlockType = "open"
	TypeSend    BlockType = "send"
	TypeReceive BlockType = "receive"
)

type Block struct {
	Type           BlockType
	Account        string
	Previous       string
	Source         string
	Destination    string
	Balance        uint64
	Representative string
	Work           string
	Signature      string
	Hash           string
}

type AccountChain struct {
	Address string
	Blocks  []*Block
	Balance uint64
	// In simulation, keys are stored here for simplicity.
	// In a real node, private keys remain in the wallet.
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

type Ledger struct {
	Accounts     map[string]*AccountChain
	PendingSends map[string]uint64 // Map: Send Hash -> Amount

	// CLI Helpers (Name <-> Address mapping)
	Directory  map[string]string // Name -> Address
	ReverseDir map[string]string // Address -> Name
}

func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return pub, priv
}

func CalculateBlockHash(b *Block) string {
	// Hash includes type, previous, source/dest, and balance for integrity
	data := fmt.Sprintf("%s%s%s%s%d%s", b.Type, b.Previous, b.Source, b.Destination, b.Balance, b.Account)
	hash := blake2b.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

func SignBlock(priv ed25519.PrivateKey, hash string) string {
	hashBytes, _ := hex.DecodeString(hash)
	signature := ed25519.Sign(priv, hashBytes)
	return hex.EncodeToString(signature)
}

func (chain *AccountChain) CreateOpenBlock(sourceHash string, amount uint64, rep string) *Block {
	block := &Block{
		Type:           TypeOpen,
		Account:        chain.Address,
		Previous:       "0000000000000000000000000000000000000000000000000000000000000000",
		Source:         sourceHash,
		Balance:        amount,
		Representative: rep,
		Work:           "pow_placeholder",
	}
	block.Hash = CalculateBlockHash(block)
	block.Signature = SignBlock(chain.PrivateKey, block.Hash)

	chain.Blocks = append(chain.Blocks, block)
	chain.Balance = amount
	return block
}

func (chain *AccountChain) CreateSendBlock(destination string, amount uint64) (*Block, error) {
	if chain.Balance < amount {
		return nil, fmt.Errorf("insufficient balance")
	}

	previousHash := chain.Blocks[len(chain.Blocks)-1].Hash
	newBalance := chain.Balance - amount
	// Persist current representative
	rep := chain.Blocks[len(chain.Blocks)-1].Representative

	block := &Block{
		Type:           TypeSend,
		Account:        chain.Address,
		Previous:       previousHash,
		Destination:    destination,
		Balance:        newBalance,
		Representative: rep,
		Work:           "pow_placeholder",
	}

	block.Hash = CalculateBlockHash(block)
	block.Signature = SignBlock(chain.PrivateKey, block.Hash)

	chain.Blocks = append(chain.Blocks, block)
	chain.Balance = newBalance
	return block, nil
}

func (chain *AccountChain) CreateReceiveBlock(sourceHash string, amount uint64) *Block {
	previousHash := chain.Blocks[len(chain.Blocks)-1].Hash
	newBalance := chain.Balance + amount
	rep := chain.Blocks[len(chain.Blocks)-1].Representative

	block := &Block{
		Type:           TypeReceive,
		Account:        chain.Address,
		Previous:       previousHash,
		Source:         sourceHash,
		Balance:        newBalance,
		Representative: rep,
		Work:           "pow_placeholder",
	}

	block.Hash = CalculateBlockHash(block)
	block.Signature = SignBlock(chain.PrivateKey, block.Hash)

	chain.Blocks = append(chain.Blocks, block)
	chain.Balance = newBalance
	return block
}

func (l *Ledger) CheckForFork(newBlock *Block) (*Block, bool) {
	chain, exists := l.Accounts[newBlock.Account]
	if !exists {
		return nil, false
	}
	for _, b := range chain.Blocks {
		if b.Previous == newBlock.Previous {
			return b, true
		}
	}
	return nil, false
}

func (l *Ledger) CalculateVoteWeight(repAddress string) uint64 {
	var weight uint64 = 0
	for _, chain := range l.Accounts {
		if len(chain.Blocks) > 0 {
			if chain.Blocks[len(chain.Blocks)-1].Representative == repAddress {
				weight += chain.Balance
			}
		}
	}
	return weight
}

func (l *Ledger) ResolveFork(existingBlock, newBlock *Block) *Block {
	fmt.Printf("\n[CONSENSUS ALERT] Fork detected on account %s\n", l.ReverseDir[newBlock.Account])
	fmt.Printf("   A: %s... (Dest: %s)\n", existingBlock.Hash[:6], l.ReverseDir[existingBlock.Destination])
	fmt.Printf("   B: %s... (Dest: %s)\n", newBlock.Hash[:6], l.ReverseDir[newBlock.Destination])

	votesA := uint64(0)
	votesB := uint64(0)

	// Simplification: All online representatives vote.
	// Honest representatives vote for the first valid block seen (A).

	uniqueReps := make(map[string]bool)
	for _, chain := range l.Accounts {
		if len(chain.Blocks) > 0 {
			uniqueReps[chain.Blocks[len(chain.Blocks)-1].Representative] = true
		}
	}

	fmt.Println("   --- Representative Voting ---")
	for repAddr := range uniqueReps {
		weight := l.CalculateVoteWeight(repAddr)
		if weight > 0 {
			repName := l.ReverseDir[repAddr]
			if repName == "" {
				repName = repAddr[:6]
			}

			// Vote: Honest nodes choose A
			fmt.Printf("   > Rep [%s] (Weight: %d) votes for A\n", repName, weight)
			votesA += weight
		}
	}

	fmt.Printf("   [RESULT] A: %d | B: %d\n", votesA, votesB)

	if votesA >= votesB {
		fmt.Println("   >> Verdict: Block A kept (Original Transaction).")
		return existingBlock
	}
	fmt.Println("   >> Verdict: Block B won.")
	return newBlock
}

func main() {
	ledger := &Ledger{
		Accounts:     make(map[string]*AccountChain),
		PendingSends: make(map[string]uint64),
		Directory:    make(map[string]string),
		ReverseDir:   make(map[string]string),
	}

	// Setup Genesis
	pubG, privG := GenerateKeyPair()
	addrG := hex.EncodeToString(pubG)
	chainG := &AccountChain{PublicKey: pubG, PrivateKey: privG, Address: addrG, Balance: 0}
	chainG.CreateOpenBlock("genesis_source", 10000000, addrG)
	ledger.Accounts[addrG] = chainG
	ledger.Directory["genesis"] = addrG
	ledger.ReverseDir[addrG] = "genesis"

	scanner := bufio.NewScanner(os.Stdin)
	fmt.Println("========================================")
	fmt.Println("   NANO BLOCKCHAIN SIMULATOR (CLI)      ")
	fmt.Println("========================================")
	fmt.Println("Available commands:")
	fmt.Println("  help                              - List available commands")
	fmt.Println("  create <name>                     - Create new wallet")
	fmt.Println("  list                              - List accounts and balances")
	fmt.Println("  send <from> <to> <amount>         - Send Nano")
	fmt.Println("  receive <name>                    - Receive pending transactions")
	fmt.Println("  history <name>                    - View local blockchain")
	fmt.Println("  attack <from> <vic1> <vic2> <amt> - Attempt Double Spend")
	fmt.Println("  exit                              - Quit")
	fmt.Println("========================================")

	for {
		fmt.Print("\nnano-cli> ")
		if !scanner.Scan() {
			break
		}
		line := scanner.Text()
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}

		cmd := parts[0]

		switch cmd {
		case "exit":
			fmt.Println("Shutting down node...")
			return

		case "help":
			fmt.Println("========================================")
			fmt.Println("Available commands:")
			fmt.Println("  help                              - List available commands")
			fmt.Println("  create <name>                     - Create new wallet")
			fmt.Println("  list                              - List accounts and balances")
			fmt.Println("  send <from> <to> <amount>         - Send Nano")
			fmt.Println("  receive <name>                    - Receive pending transactions")
			fmt.Println("  history <name>                    - View local blockchain")
			fmt.Println("  attack <from> <vic1> <vic2> <amt> - Attempt Double Spend")
			fmt.Println("  exit                              - Quit")
			fmt.Println("========================================")

		case "create":
			if len(parts) < 2 {
				fmt.Println("Usage: create <name>")
				continue
			}
			name := parts[1]
			if _, exists := ledger.Directory[name]; exists {
				fmt.Println("Error: Name already exists.")
				continue
			}
			pub, priv := GenerateKeyPair()
			addr := hex.EncodeToString(pub)
			// Create empty account (Open block created on first receive)
			ledger.Accounts[addr] = &AccountChain{PublicKey: pub, PrivateKey: priv, Address: addr, Balance: 0}
			ledger.Directory[name] = addr
			ledger.ReverseDir[addr] = name
			fmt.Printf("Wallet created: %s (Addr: %s...)\n", name, addr[:8])

		case "list":
			fmt.Printf("%-15s | %-15s | %s\n", "NAME", "BALANCE", "REPRESENTATIVE")
			fmt.Println(strings.Repeat("-", 60))
			for name, addr := range ledger.Directory {
				chain := ledger.Accounts[addr]
				repName := "N/A"
				if len(chain.Blocks) > 0 {
					repAddr := chain.Blocks[len(chain.Blocks)-1].Representative
					if n, ok := ledger.ReverseDir[repAddr]; ok {
						repName = n
					} else {
						repName = repAddr[:6] + "..."
					}
				}
				fmt.Printf("%-15s | %-15d | %s\n", name, chain.Balance, repName)
			}

		case "send":
			if len(parts) < 4 {
				fmt.Println("Usage: send <from> <to> <amount>")
				continue
			}
			fromName, toName := parts[1], parts[2]
			valStr := parts[3]
			amount, err := strconv.ParseUint(valStr, 10, 64)
			if err != nil {
				fmt.Println("Error: Invalid amount.")
				continue
			}

			fromAddr, ok1 := ledger.Directory[fromName]
			toAddr, ok2 := ledger.Directory[toName]
			if !ok1 || !ok2 {
				fmt.Println("Error: Source or destination account not found.")
				continue
			}

			chain := ledger.Accounts[fromAddr]
			block, err := chain.CreateSendBlock(toAddr, amount)
			if err != nil {
				fmt.Printf("Error creating block: %v\n", err)
				continue
			}

			ledger.PendingSends[block.Hash] = amount
			fmt.Printf("Sent! Block Hash: %s...\n", block.Hash[:10])
			fmt.Println("   (Funds marked 'Pending' until recipient executes 'receive')")

		case "receive":
			if len(parts) < 2 {
				fmt.Println("Usage: receive <name>")
				continue
			}
			name := parts[1]
			addr, ok := ledger.Directory[name]
			if !ok {
				fmt.Println("Error: Account not found.")
				continue
			}

			chain := ledger.Accounts[addr]

			found := false
			for sendHash, amount := range ledger.PendingSends {
				for _, senderChain := range ledger.Accounts {
					for _, b := range senderChain.Blocks {
						if b.Hash == sendHash && b.Destination == addr {
							// Found a pending send directed to us

							var blk *Block
							if len(chain.Blocks) == 0 {
								// First block must be Open. Delegate to Genesis by default.
								genesisAddr := ledger.Directory["genesis"]
								blk = chain.CreateOpenBlock(sendHash, amount, genesisAddr)
								fmt.Printf("OPEN Block created! Account activated.\n")
							} else {
								blk = chain.CreateReceiveBlock(sendHash, amount)
								fmt.Printf("RECEIVE Block created!\n")
							}

							fmt.Printf("   New Balance: %d | Hash: %s...\n", chain.Balance, blk.Hash[:10])
							delete(ledger.PendingSends, sendHash)
							found = true
							goto EndReceive
						}
					}
				}
			}
		EndReceive:
			if !found {
				fmt.Println("No pending funds found for this account.")
			}

		case "history":
			if len(parts) < 2 {
				fmt.Println("Usage: history <name>")
				continue
			}
			addr, ok := ledger.Directory[parts[1]]
			if !ok {
				fmt.Println("Account not found.")
				continue
			}
			chain := ledger.Accounts[addr]
			fmt.Printf("Blockchain for %s (%d blocks):\n", parts[1], len(chain.Blocks))
			for i, b := range chain.Blocks {
				tipo := fmt.Sprintf("[%s]", b.Type)
				hash := b.Hash[:8] + "..."
				prev := "0000..."
				if len(b.Previous) > 8 {
					prev = b.Previous[:8] + "..."
				}
				fmt.Printf("  %d. %-10s Hash: %s | Prev: %s | Bal: %d\n", i+1, tipo, hash, prev, b.Balance)
			}

		case "attack":
			if len(parts) < 5 {
				fmt.Println("Usage: attack <attacker> <vic1> <vic2> <amount>")
				fmt.Println("Attempts to send the SAME funds to two people.")
				continue
			}
			attackerName, v1Name, v2Name := parts[1], parts[2], parts[3]
			valStr := parts[4]
			amount, _ := strconv.ParseUint(valStr, 10, 64)

			addrAttacker := ledger.Directory[attackerName]
			addrV1 := ledger.Directory[v1Name]
			addrV2 := ledger.Directory[v2Name]
			chainA := ledger.Accounts[addrAttacker]

			// 1. Real Transaction (Valid)
			fmt.Printf("Starting Attack...\n1. Generating valid send to %s...\n", v1Name)
			block1, err := chainA.CreateSendBlock(addrV1, amount)
			if err != nil {
				fmt.Println("Error:", err)
				continue
			}
			ledger.PendingSends[block1.Hash] = amount

			// 2. Malicious Transaction (Fork)
			fmt.Printf("2. Generating conflicting send to %s (Double Spend)...\n", v2Name)

			// Manually recreate block using the SAME Previous hash as block1
			block2 := &Block{
				Type:           TypeSend,
				Account:        chainA.Address,
				Previous:       block1.Previous, // <--- The Exploit
				Destination:    addrV2,
				Balance:        block1.Balance,
				Representative: chainA.Blocks[len(chainA.Blocks)-1].Representative,
				Work:           "malicious_pow",
			}
			block2.Hash = CalculateBlockHash(block2)
			block2.Signature = SignBlock(chainA.PrivateKey, block2.Hash)

			// 3. Network detects conflict
			existing, isFork := ledger.CheckForFork(block2)
			if isFork {
				winner := ledger.ResolveFork(existing, block2)
				if winner == block2 {
					fmt.Println("ATTACK SUCCESSFUL - Network accepted block B")
				} else {
					fmt.Println("ATTACK FAILED - Nano network rejected block B.")
					fmt.Println("Only the transaction to", v1Name, "is valid.")
				}
			} else {
				fmt.Println("Error: Simulation did not detect fork.")
			}

		default:
			fmt.Println("Unknown command. Try 'help' to see the available commands...")
		}
	}
}