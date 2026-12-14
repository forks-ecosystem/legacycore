package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"legacycoin/legacy-go/internal/txsvc"
	"legacycoin/legacy-go/internal/wallet"
)

type Service struct {
	dataDir       string
	rpcURL        string
	rpcUser       string
	rpcPass       string
	rpcCookiePath string // например /home/coin/.legacycoin/.cookie
	chains        *txsvc.Manager
	apiKey        string
	// db is the optional wallet_db audit connection (system_wallets /
	// wallet_requests). nil means audit logging is disabled.
	db *sql.DB
}

func NewService(dataDir string) *Service {
	rpcURL := getEnv("LEGACYCOIN_RPC_URL", "")
	rpcUser := getEnv("LEGACYCOIN_RPC_USER", "")
	rpcPass := getEnv("LEGACYCOIN_RPC_PASS", "")
	rpcCookiePath := getEnv("LEGACYCOIN_COOKIE_PATH", "")

	svc := &Service{
		dataDir:       dataDir,
		rpcURL:        rpcURL,
		rpcUser:       rpcUser,
		rpcPass:       rpcPass,
		rpcCookiePath: rpcCookiePath,
		chains:        txsvc.NewManager(),
		apiKey:        getEnv("LEGACYCOIN_API_KEY", ""),
	}

	// Optional audit sink. Fail-open: if the DB is unreachable the agent keeps
	// serving, it just does not record wallet_requests.
	if dsn := getEnv("LEGACYCOIN_WALLET_DB_DSN", ""); dsn != "" {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			log.Printf("audit: open wallet_db: %v (audit disabled)", err)
		} else if err := db.Ping(); err != nil {
			log.Printf("audit: ping wallet_db: %v (audit disabled)", err)
			db.Close()
		} else {
			svc.db = db
			log.Printf("audit: wallet_db connected")
		}
	}
	return svc
}

// clientIP extracts the peer IP from a request without the port.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ensureWallet resolves a system_wallets row for address, creating it if
// missing, and returns its id. ownerType defaults to 'system'.
func (s *Service) ensureWallet(currency, network, address, ownerType, purpose, label string, userID *int) (int64, error) {
	if s.db == nil {
		return 0, fmt.Errorf("audit disabled")
	}
	if ownerType == "" {
		ownerType = "system"
	}
	var id int64
	err := s.db.QueryRow(`
		INSERT INTO system_wallets (currency, network, address, owner_type, purpose, label, user_id)
		VALUES ($1, NULLIF($2,''), $3, $4, NULLIF($5,''), NULLIF($6,''), $7)
		ON CONFLICT (address) DO UPDATE SET address = EXCLUDED.address
		RETURNING id`,
		currency, network, address, ownerType, purpose, label, userID,
	).Scan(&id)
	return id, err
}

// logRequest appends a row to wallet_requests. It never returns an error to the
// caller: audit failures are logged and swallowed so they cannot break serving.
func (s *Service) logRequest(walletID int64, userID, actorID *int, actorType, action, ip, ua, sessionID, txHash string, amount *int64, meta map[string]any) {
	if s.db == nil {
		return
	}
	if actorType == "" {
		actorType = "system"
	}
	var metaStr any
	if meta != nil {
		if b, err := json.Marshal(meta); err == nil {
			metaStr = string(b)
		}
	}
	var amt any
	if amount != nil {
		amt = *amount
	}
	if _, err := s.db.Exec(`
		INSERT INTO wallet_requests
		  (wallet_id, user_id, actor_id, actor_type, action, ip, user_agent, session_id, tx_hash, amount, metadata)
		VALUES ($1,$2,$3,$4,CAST($5 AS wallet_action),NULLIF($6,'')::inet,NULLIF($7,''),NULLIF($8,''),NULLIF($9,''),$10,$11::jsonb)`,
		walletID, userID, actorID, actorType, action, ip, ua, sessionID, txHash, amt, metaStr,
	); err != nil {
		log.Printf("audit: insert wallet_requests (%s): %v", action, err)
	}
}

// extractTxHash pulls a tx id out of a chain send response, which may be a
// string or a map with txid/hash.
func extractTxHash(res any) string {
	switch v := res.(type) {
	case string:
		return v
	case map[string]any:
		for _, k := range []string{"txid", "txId", "hash", "txHash"} {
			if s, ok := v[k].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func (s *Service) walletDir(name string) string {
	return filepath.Join(s.dataDir, "wallets", filepath.Clean(name))
}

func (s *Service) resolveDir(name string) string {
	if name == "default" {
		return s.dataDir
	}
	return s.walletDir(name)
}

func jsonResp(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, status int, msg string) {
	jsonResp(w, status, map[string]string{"error": msg})
}

func (s *Service) rpcCall(method string, params any) (any, error) {
	// The node rate-limits RPC (token bucket ~60/s burst, 1/s sustained, per
	// client IP). Retry with a 1s delay so bursts of getaddressbalance calls
	// drain into the bucket instead of returning zeros.
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		res, err := s.rpcCallOnce(method, params)
		if err == nil {
			return res, nil
		}
		lastErr = err
		time.Sleep(time.Second)
	}
	return nil, lastErr
}

func (s *Service) rpcCallOnce(method string, params any) (any, error) {
	return s.rpcCallOnceWallet(method, params, "")
}

// rpcCallWallet runs an RPC against a named node wallet by setting the
// X-LegacyCoin-Wallet header, which is how the node selects the wallet (see
// internal/rpc/server.go). This keeps the node the single writer of its wallet
// files, so a key derived here is owned and persisted by the node itself.
func (s *Service) rpcCallWallet(name, method string, params any) (any, error) {
	return s.rpcCallOnceWallet(method, params, name)
}

func (s *Service) rpcCallOnceWallet(method string, params any, walletHeader string) (any, error) {
	if s.rpcURL == "" {
		return nil, fmt.Errorf("RPC not configured")
	}

	user, pass := s.rpcUser, s.rpcPass
	if user == "" && s.rpcCookiePath != "" {
		var err error
		user, pass, err = loadRPCCookie(s.rpcCookiePath)
		if err != nil {
			return nil, fmt.Errorf("rpc cookie: %w", err)
		}
	}

	reqBody := map[string]any{
		"jsonrpc": "1.0",
		"method":  method,
		"params":  params,
		"id":      1,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, s.rpcURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if walletHeader != "" {
		req.Header.Set("X-LegacyCoin-Wallet", walletHeader)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// не JSON (Unauthorized и т.п.)
	if len(respBody) == 0 || (respBody[0] != '{' && respBody[0] != '[') {
		return nil, fmt.Errorf("rpc status=%d non-json: %s", resp.StatusCode, truncateForErr(string(respBody), 200))
	}

	var result struct {
		Result any `json:"result"`
		Error  any `json:"error"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("rpc json: %w; body=%s", err, truncateForErr(string(respBody), 200))
	}
	if result.Error != nil {
		return nil, fmt.Errorf("%v", result.Error)
	}
	return result.Result, nil
}

func truncateForErr(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func loadRPCCookie(path string) (user, pass string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(b))
	user, pass, ok := strings.Cut(line, ":")
	if !ok || pass == "" {
		return "", "", fmt.Errorf("invalid rpc cookie file %q", path)
	}
	return user, pass, nil
}

// POST /api/generate-seed
// Body: {"name": "my-wallet", "address_count": 5}  (address_count optional, default 1)
func (s *Service) handleGenerateSeed(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		AddressCount int    `json:"address_count"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, 400, "invalid json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		jsonErr(w, 400, "name is required")
		return
	}
	if req.Name == "default" {
		jsonErr(w, 400, "'default' is the root wallet, use restore-wallet")
		return
	}
	if req.AddressCount <= 0 {
		req.AddressCount = 1
	}

	dir := s.walletDir(req.Name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); err == nil {
		jsonErr(w, 409, "wallet already exists")
		return
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	wal, err := wallet.Open(dir)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}

	seedHex, err := wal.SetHDSeed("")
	if err != nil {
		jsonErr(w, 500, "set seed: "+err.Error())
		return
	}

	addrs := make([]string, req.AddressCount)
	for i := 0; i < req.AddressCount; i++ {
		addr, err := wal.NewAddress()
		if err != nil {
			jsonErr(w, 500, "new address: "+err.Error())
			return
		}
		addrs[i] = addr
	}

	hybridAddr, err := wal.NewHybridAddress()
	if err != nil {
		hybridAddr = ""
	}

	s.auditCreate(r, req.Name, addrs, "agent:generate-seed")

	jsonResp(w, 200, map[string]any{
		"wallet":          req.Name,
		"mnemonic":        wal.Mnemonic(),
		"seed_hex":        seedHex,
		"classic_address": addrs[0],
		"addresses":       addrs,
		"hybrid_address":  hybridAddr,
	})
}

// auditCreate records a wallet/address creation in wallet_requests, registering
// the first address in system_wallets so the row has a wallet_id.
func (s *Service) auditCreate(r *http.Request, name string, addrs []string, source string) {
	if s.db == nil || len(addrs) == 0 {
		return
	}
	wid, err := s.ensureWallet("LBTC", "lbtc", addrs[0], "system", "wallet_root", name, nil)
	if err != nil {
		log.Printf("audit: ensureWallet (%s): %v", name, err)
		return
	}
	s.logRequest(wid, nil, nil, "system", "create", clientIP(r), r.UserAgent(), "", "", nil,
		map[string]any{"source": source, "wallet": name, "addresses": len(addrs)})
}

// POST /api/restore-wallet
// Body: {"name": "my-wallet", "mnemonic": "...", "address_count": 5}
func (s *Service) handleRestoreWallet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		Mnemonic     string `json:"mnemonic"`
		AddressCount int    `json:"address_count"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, 400, "invalid json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Mnemonic = strings.TrimSpace(req.Mnemonic)
	if req.Name == "" {
		jsonErr(w, 400, "name is required")
		return
	}
	if req.Mnemonic == "" {
		jsonErr(w, 400, "mnemonic is required")
		return
	}
	if req.AddressCount <= 0 {
		req.AddressCount = 5
	}

	dir := s.walletDir(req.Name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); err == nil {
		jsonErr(w, 409, "wallet already exists")
		return
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	wal, err := wallet.Open(dir)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}

	if _, err := wal.SetHDMnemonic(req.Mnemonic); err != nil {
		jsonErr(w, 400, "invalid mnemonic: "+err.Error())
		return
	}

	addrs := make([]string, req.AddressCount)
	for i := 0; i < req.AddressCount; i++ {
		addr, err := wal.NewAddress()
		if err != nil {
			jsonErr(w, 500, "new address: "+err.Error())
			return
		}
		addrs[i] = addr
	}

	hybridAddr, err := wal.NewHybridAddress()
	if err != nil {
		hybridAddr = ""
	}

	s.auditCreate(r, req.Name, addrs, "agent:restore-wallet")

	jsonResp(w, 200, map[string]any{
		"wallet":          req.Name,
		"mnemonic":        wal.Mnemonic(),
		"classic_address": addrs[0],
		"addresses":       addrs,
		"hybrid_address":  hybridAddr,
	})
}

// POST /api/wallet/{name}
func (s *Service) handleGetWallet(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/wallet/")
	path = strings.TrimSpace(path)

	if path == "" {
		jsonErr(w, 400, "wallet name required")
		return
	}

	// GET /api/wallet/{name}/address/{addr}/info
	if r.Method == http.MethodGet && strings.HasSuffix(path, "/info") {
		if marker := strings.Index(path, "/address/"); marker > 0 {
			name := strings.TrimSpace(path[:marker])
			addr := strings.TrimSuffix(strings.TrimSpace(path[marker+len("/address/"):]), "/info")
			if name != "" && addr != "" && !strings.Contains(addr, "/") {
				s.handleGetAddressInfo(w, r, name, addr)
				return
			}
		}
	}

	if strings.HasSuffix(path, "/newaddress") && r.Method == http.MethodPost {
		name := strings.TrimSuffix(path, "/newaddress")
		s.handleNewAddress(w, r, name)
		return
	}

	if strings.HasSuffix(path, "/newhybridaddress") && r.Method == http.MethodPost {
		name := strings.TrimSuffix(path, "/newhybridaddress")
		s.handleNewHybridAddress(w, r, name)
		return
	}

	if strings.HasSuffix(path, "/listunspent") {
		name := strings.TrimSuffix(path, "/listunspent")
		s.handleListUnspent(w, r, name)
		return
	}

	if strings.HasSuffix(path, "/balance") {
		name := strings.TrimSuffix(path, "/balance")
		s.handleGetBalance(w, r, name)
		return
	}

	if strings.HasSuffix(path, "/balances") {
		name := strings.TrimSuffix(path, "/balances")
		s.handleGetBalances(w, r, name)
		return
	}

	if strings.HasSuffix(path, "/mnemonic") {
		name := strings.TrimSuffix(path, "/mnemonic")
		s.handleGetMnemonic(w, r, name)
		return
	}

	dir := s.resolveDir(path)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); os.IsNotExist(err) {
		jsonErr(w, 404, "wallet not found")
		return
	}

	wal, err := wallet.Open(dir)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}

	addrs := wal.ListAddresses()
	info := wal.SecurityInfo()

	jsonResp(w, 200, map[string]any{
		"wallet":    path,
		"addresses": addrs,
		"info":      info,
	})
}

// GET /api/wallet/{name}/mnemonic
func (s *Service) handleGetMnemonic(w http.ResponseWriter, r *http.Request, name string) {
	dir := s.resolveDir(name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); os.IsNotExist(err) {
		jsonErr(w, 404, "wallet not found")
		return
	}

	wal, err := wallet.Open(dir)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}

	mnemonic := wal.Mnemonic()
	if mnemonic == "" {
		jsonErr(w, 404, "mnemonic not available")
		return
	}

	var lines []string
	for i, w := range strings.Fields(mnemonic) {
		lines = append(lines, fmt.Sprintf("%2d. %s", i+1, w))
	}

	if s.db != nil {
		if addrs := wal.ListAddresses(); len(addrs) > 0 {
			if wid, err := s.ensureWallet("LBTC", "lbtc", addrs[0], "system", "wallet_root", name, nil); err == nil {
				s.logRequest(wid, nil, nil, "system", "key_access", clientIP(r), r.UserAgent(), "", "", nil,
					map[string]any{"purpose": "mnemonic_export", "wallet": name})
			}
		}
	}

	jsonResp(w, 200, map[string]any{
		"wallet":            name,
		"mnemonic":          mnemonic,
		"mnemonic_b64":      base64.StdEncoding.EncodeToString([]byte(mnemonic)),
		"mnemonic_numbered": strings.Join(lines, "  "),
	})
}

// POST /api/wallet/{name}/newaddress
//
// Node-owned deposit address. The private key is generated inside the node's
// wallet and never leaves it: the agent asks the node to derive the address (the
// node is the single writer of its wallet files), so the exchange can later sign
// for or sweep it, and a wallet-file/mnemonic backup restores the key. Requires
// the X-Api-Key header, fail-closed, because a derived key is a spendable node
// key.
func (s *Service) handleNewAddress(w http.ResponseWriter, r *http.Request, name string) {
	if s.apiKey == "" {
		jsonErr(w, 503, "newaddress is disabled: LEGACYCOIN_API_KEY is not configured")
		return
	}
	if r.Header.Get("X-Api-Key") != s.apiKey {
		jsonErr(w, 401, "missing or invalid X-Api-Key")
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		jsonErr(w, 400, "wallet name required")
		return
	}

	// Optional audit metadata. Body may be empty (existing callers send none).
	var opt struct {
		Currency  string `json:"currency"`
		Network   string `json:"network"`
		OwnerType string `json:"owner_type"`
		Purpose   string `json:"purpose"`
		Label     string `json:"label"`
		UserID    *int   `json:"user_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&opt)

	res, err := s.rpcCallWallet(name, "getnewaddress", []any{})
	if err != nil {
		// The wallet may not be loaded in the node yet: create+load it, then
		// retry exactly once. createwallet is a no-op-ish load when the file
		// already exists.
		if _, cerr := s.rpcCall("createwallet", []string{name}); cerr != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		res, err = s.rpcCallWallet(name, "getnewaddress", []any{})
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
	}

	if s.db != nil {
		if address, ok := res.(string); ok && address != "" {
			currency := opt.Currency
			if currency == "" {
				currency = "LBTC"
			}
			network := opt.Network
			if network == "" {
				network = strings.ToLower(currency)
			}
			if wid, err := s.ensureWallet(currency, network, address, opt.OwnerType, opt.Purpose, opt.Label, opt.UserID); err != nil {
				log.Printf("audit: ensureWallet (%s): %v", address, err)
			} else {
				s.logRequest(wid, opt.UserID, nil, "system", "create", clientIP(r), r.UserAgent(), "", "", nil,
					map[string]any{"source": "agent:newaddress", "wallet": name, "coin": currency})
			}
		}
	}

	jsonResp(w, 200, map[string]any{
		"wallet":  name,
		"address": res,
	})
}

// POST /api/wallet/{name}/newhybridaddress
//
// Hybrid-адрес для депозита (classic ECDSA + ML-DSA-65). Ключ целиком
// создаёт и сохраняет нода: агент лишь просит wallet-scoped RPC ноды выдать
// новый адрес (X-LegacyCoin-Wallet). Файл кошелька принадлежит ноде, поэтому
// агент не открывает и не перезаписывает wallet.json. Hybrid-ключи случайные
// и не выводятся из seed, поэтому wallet.json нужно бэкапить отдельно от
// мнемоники.
func (s *Service) handleNewHybridAddress(w http.ResponseWriter, r *http.Request, name string) {
	if s.apiKey == "" {
		jsonErr(w, 503, "newhybridaddress is disabled: LEGACYCOIN_API_KEY is not configured")
		return
	}
	if r.Header.Get("X-Api-Key") != s.apiKey {
		jsonErr(w, 401, "missing or invalid X-Api-Key")
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		jsonErr(w, 400, "wallet name required")
		return
	}

	// Необязательные поля аудита, те же, что у newaddress.
	var opt struct {
		Currency  string `json:"currency"`
		Network   string `json:"network"`
		OwnerType string `json:"owner_type"`
		Purpose   string `json:"purpose"`
		Label     string `json:"label"`
		UserID    *int   `json:"user_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&opt)

	res, err := s.rpcCallWallet(name, "getnewhybridaddress", []any{})
	if err != nil {
		// Кошелёк может лежать на диске, но ещё не быть загруженным в ноду:
		// createwallet загрузит его (или создаст пустой, если он новый),
		// после чего повторяем запрос ровно один раз.
		if _, cerr := s.rpcCall("createwallet", []string{name}); cerr != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		res, err = s.rpcCallWallet(name, "getnewhybridaddress", []any{})
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
	}

	address := rpcAddress(res)
	if address == "" {
		jsonErr(w, 502, "node returned no address")
		return
	}

	if s.db != nil {
		currency := opt.Currency
		if currency == "" {
			currency = "LBTC"
		}
		network := opt.Network
		if network == "" {
			network = strings.ToLower(currency)
		}
		if wid, err := s.ensureWallet(currency, network, address, opt.OwnerType, opt.Purpose, opt.Label, opt.UserID); err != nil {
			log.Printf("audit: ensureWallet (%s): %v", address, err)
		} else {
			s.logRequest(wid, opt.UserID, nil, "system", "create", clientIP(r), r.UserAgent(), "", "", nil,
				map[string]any{"source": "agent:newhybridaddress", "wallet": name, "coin": currency})
		}
	}

	jsonResp(w, 200, map[string]any{
		"wallet":  name,
		"address": address,
		"type":    "hybrid",
	})
}

// rpcAddress достаёт адрес из ответа RPC: getnewaddress возвращает строку,
// getnewhybridaddress — объект с полем address.
func rpcAddress(res any) string {
	switch v := res.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		if s, ok := v["address"].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// GET /api/wallet/{name}/address/{addr}/info
//
// Wallet-scoped getaddressinfo. Возвращает ismine, solvable и is_hybrid,
// чтобы биржа могла проверить, что депозитный адрес действительно может
// подписать нода, до зачисления депозита или построения вывода. Только
// чтение: ключевой материал не отдаётся.
func (s *Service) handleGetAddressInfo(w http.ResponseWriter, r *http.Request, name, addr string) {
	if r.Method != http.MethodGet {
		jsonErr(w, 405, "method not allowed")
		return
	}
	name = strings.TrimSpace(name)
	addr = strings.TrimSpace(addr)
	if name == "" || addr == "" {
		jsonErr(w, 400, "wallet name and address required")
		return
	}
	dir := s.resolveDir(name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); os.IsNotExist(err) {
		jsonErr(w, 404, "wallet not found")
		return
	}

	res, err := s.rpcCallWallet(name, "getaddressinfo", []any{addr})
	if err != nil {
		// Тот же retry с загрузкой по требованию, что и у create-маршрутов:
		// файл есть, но после рестарта нода могла ещё не загрузить кошелёк.
		if _, cerr := s.rpcCall("createwallet", []string{name}); cerr != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		res, err = s.rpcCallWallet(name, "getaddressinfo", []any{addr})
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
	}

	row, ok := res.(map[string]any)
	if !ok {
		jsonErr(w, 502, "unexpected getaddressinfo response")
		return
	}
	row["wallet"] = name
	jsonResp(w, 200, row)
}

// GET /api/wallets
func (s *Service) handleListWallets(w http.ResponseWriter, r *http.Request) {
	var names []string

	if _, err := os.Stat(filepath.Join(s.dataDir, "wallet.json")); err == nil {
		names = append(names, "default")
	}

	walletsDir := filepath.Join(s.dataDir, "wallets")
	entries, err := os.ReadDir(walletsDir)
	if err == nil {
		for _, e := range entries {
			// "default" is the root wallet (/data/wallet.json), skip nested default dir
			if e.IsDir() && e.Name() != "default" {
				names = append(names, e.Name())
			}
		}
	}

	jsonResp(w, 200, map[string]any{"wallets": names})
}

// GET /api/wallet/{name}/listunspent?minconf=1&maxconf=9999999
// Возвращает UTXO кошелька.
func (s *Service) handleListUnspent(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		jsonErr(w, 405, "method not allowed")
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		jsonErr(w, 400, "wallet name required")
		return
	}

	// 1. проверить, что кошелёк существует на диске (как в handleGetBalance)
	dir := s.resolveDir(name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); os.IsNotExist(err) {
		jsonErr(w, 404, "wallet not found: "+name)
		return
	}

	// 2. parse minconf/maxconf
	minconf := 1
	if v := r.URL.Query().Get("minconf"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			minconf = n
		}
	}
	maxconf := 9999999
	if v := r.URL.Query().Get("maxconf"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			maxconf = n
		}
	}

	// 3. listunspent с заголовком X-LegacyCoin-Wallet (метод сервиса)
	raw, err := s.rpcCallWallet(name, "listunspent", []any{minconf, maxconf})
	if err != nil {
		jsonResp(w, 503, map[string]any{
			"error":  "listunspent failed: " + err.Error(),
			"code":   "rpc_error",
			"wallet": name,
		})
		return
	}

	// 4. нормализация: amount_base_units ↔ amount
	arr, ok := raw.([]any)
	if !ok {
		jsonResp(w, 500, map[string]any{
			"error":  fmt.Sprintf("listunspent: unexpected type %T", raw),
			"code":   "decode_error",
			"wallet": name,
		})
		return
	}

	utxos := make([]map[string]any, 0, len(arr))
	for _, v := range arr {
		if m, ok := v.(map[string]any); ok {
			utxos = append(utxos, m)
		}
	}

	var total int64
	for _, u := range utxos {
		if v, ok := u["amount_base_units"].(float64); ok {
			u["amount"] = v / 1e8
			total += int64(v)
		} else if v, ok := u["amount"].(float64); ok {
			total += int64(v * 1e8)
			u["amount_base_units"] = int64(v * 1e8)
		}
		if _, ok := u["confirmations"]; !ok {
			u["confirmations"] = 0
		}
	}

	jsonResp(w, 200, map[string]any{
		"wallet":           name,
		"wallet_loaded":    true,
		"count":            len(utxos),
		"total_base_units": total,
		"total":            float64(total) / 1e8,
		"minconf":          minconf,
		"maxconf":          maxconf,
		"utxos":            utxos,
	})
}

// GET /api/wallet/{name}/balance
func (s *Service) handleGetBalance(w http.ResponseWriter, r *http.Request, name string) {
	dir := s.resolveDir(name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); os.IsNotExist(err) {
		jsonErr(w, 404, "wallet not found")
		return
	}
	wal, err := wallet.Open(dir)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	addrs := wal.ListAddresses()
	if len(addrs) == 0 {
		jsonResp(w, 200, map[string]any{"wallet": name, "balance": 0, "addresses": 0})
		return
	}
	totalBalance := 0.0
	totalReceived := 0.0
	for _, addr := range addrs {
		result, err := s.rpcCall("getaddressbalance", []any{addr})
		if err != nil {
			continue
		}
		if m, ok := result.(map[string]any); ok {
			if b, ok := m["balance"].(float64); ok {
				totalBalance += b
			}
			if r, ok := m["received"].(float64); ok {
				totalReceived += r
			}
		}
	}
	jsonResp(w, 200, map[string]any{
		"wallet":    name,
		"balance":   totalBalance,
		"received":  totalReceived,
		"addresses": len(addrs),
	})
}

// GET /api/wallet/{name}/balances
func (s *Service) handleGetBalances(w http.ResponseWriter, r *http.Request, name string) {
	dir := s.resolveDir(name)
	if _, err := os.Stat(filepath.Join(dir, "wallet.json")); os.IsNotExist(err) {
		jsonErr(w, 404, "wallet not found")
		return
	}
	wal, err := wallet.Open(dir)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	addrs := wal.ListAddresses()
	type addrBalance struct {
		Address  string  `json:"address"`
		Balance  float64 `json:"balance"`
		Received float64 `json:"received"`
	}
	var balances []addrBalance
	totalBalance := 0.0
	for _, addr := range addrs {
		ab := addrBalance{Address: addr}
		result, err := s.rpcCall("getaddressbalance", []any{addr})
		if err != nil {
			balances = append(balances, ab)
			continue
		}
		if m, ok := result.(map[string]any); ok {
			if b, ok := m["balance"].(float64); ok {
				ab.Balance = b
				totalBalance += b
			}
			if r, ok := m["received"].(float64); ok {
				ab.Received = r
			}
		}
		balances = append(balances, ab)
	}
	jsonResp(w, 200, map[string]any{
		"wallet":    name,
		"balance":   totalBalance,
		"addresses": balances,
	})
}

// ---------------------------------------------------------------------------
// Transaction Service API (Phase 1 - read-only, Phase 2 - send)
//   GET  /api/chain/{coin}/balance/{address}
//   GET  /api/chain/{coin}/utxos/{address}[?minconf=N]
//   GET  /api/chain/{coin}/validate/{address}
//   GET  /api/chain/{coin}/history/{address}
//   POST /api/chain/{coin}/send        body {from,to,amount,fee,privateKey}
// ---------------------------------------------------------------------------

func (s *Service) handleChain(w http.ResponseWriter, r *http.Request) {
	// /api/chain/{coin}/{op}[/{address}]
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/chain/"), "/", 3)
	if len(parts) != 2 && len(parts) != 3 {
		jsonErr(w, 400, "expected /api/chain/{coin}/{op}[/{address}]")
		return
	}
	coin, op := parts[0], parts[1]
	rest := ""
	if len(parts) == 3 {
		rest = parts[2]
	}
	chain, err := s.chains.Get(coin)
	if err != nil {
		jsonErr(w, 404, err.Error())
		return
	}

	switch op {
	case "balance":
		s.handleChainBalance(w, chain, rest)
	case "gasbalance":
		// Native-gas balance for the EVM chains: the hot float must hold gas to
		// pay any transfer, and this is the number the operators watch.
		if bc, ok := chain.(txsvc.BEP20TokenChain); ok {
			native, err := bc.NativeBalance(rest)
			if err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			wei := native.Int64()
			symbol := "BNB"
			if gs, ok := chain.(interface{ GasSymbol() string }); ok {
				symbol = gs.GasSymbol()
			}
			jsonResp(w, 200, map[string]any{
				"symbol":  symbol,
				"address": rest,
				"wei":     wei,
				"balance": fmt.Sprintf("%.10f", float64(wei)/1e18),
			})
			return
		}
		jsonErr(w, 404, "coin does not expose a native gas balance")
	case "utxos":
		s.handleChainUtxos(w, r, chain, rest)
	case "validate":
		s.handleChainValidate(w, chain, rest)
	case "history":
		s.handleChainHistory(w, chain, rest)
	case "estimate":
		s.handleChainEstimate(w, r, chain, rest)
	case "send":
		s.handleChainSend(w, r, chain, rest, coin)
	case "rpc":
		s.handleChainRPC(w, r, coin, chain)
	default:
		jsonErr(w, 400, "unknown op "+op)
	}
}

// ---------------------------------------------------------------------------
// Raw JSON-RPC pass-through (POST /api/chain/{coin}/rpc)
//
// The high-level ops cover the common flows, but the operational scripts
// (deposit monitor, ledger sync, treasury funding) still need node-level
// methods the agent does not wrap individually: getaddresstxids,
// getrawtransaction, gettransaction, sweepallraw, getwalletsummary... Rather
// than adding an op per method, the node-backed chain exposes a pass-through.
// Scope guards:
//   - only the node-backed chain (lbtc) serves it: every other registered
//     chain is a REST/scan driver with no JSON-RPC surface to proxy;
//   - X-Api-Key required, because the op can spend (sweepallraw,
//     sendtoaddress) and, if misused, reach key-export methods;
//   - credential and lifecycle methods are refused unconditionally.
// ---------------------------------------------------------------------------

var rpcForbiddenMethods = map[string]bool{
	"dumpprivkey": true, "dumpprivatekeys": true, "dumpwallet": true,
	"backupwallet": true, "importprivkey": true, "importwallet": true,
	"encryptwallet": true, "walletpassphrase": true, "walletpassphrasechange": true,
	"stop": true,
}

func (s *Service) handleChainRPC(w http.ResponseWriter, r *http.Request, coin string, chain txsvc.Blockchain) {
	if r.Method != http.MethodPost {
		jsonErr(w, 405, "rpc requires POST")
		return
	}
	// Only node-backed chains have a JSON-RPC surface to proxy: lbtc (the
	// agent's own RPC client) and rvn (adapter RPCPassThrough).
	if coin != "lbtc" && coin != "rvn" {
		jsonErr(w, 404, "rpc pass-through is only served for node-backed chains (lbtc, rvn)")
		return
	}
	if s.apiKey == "" {
		jsonErr(w, 503, "rpc is disabled: LEGACYCOIN_API_KEY is not configured")
		return
	}
	if r.Header.Get("X-Api-Key") != s.apiKey {
		jsonErr(w, 401, "missing or invalid X-Api-Key")
		return
	}
	var req struct {
		Method string `json:"method"`
		Params []any  `json:"params"`
		Wallet string `json:"wallet"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		jsonErr(w, 400, "invalid JSON body")
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		jsonErr(w, 400, "method is required")
		return
	}
	if rpcForbiddenMethods[method] {
		log.Printf("chain rpc pass-through refused: %s from %s", method, r.RemoteAddr)
		jsonErr(w, 403, "rpc method is refused by the pass-through policy: "+method)
		return
	}
	params := req.Params
	if params == nil {
		params = []any{}
	}

	var result any
	var err error
	if coin == "rvn" {
		pt, ok := chain.(txsvc.RPCPassThrough)
		if !ok {
			jsonErr(w, 503, "rvn rpc pass-through is not available")
			return
		}
		result, err = pt.RPCPassThrough(method, params)
	} else {
		result, err = s.rpcCallOnceWallet(method, params, req.Wallet)
	}
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("chain rpc pass-through: %s coin=%s wallet=%q", method, coin, req.Wallet)
	jsonResp(w, 200, map[string]any{"method": req.Method, "coin": coin, "wallet": req.Wallet, "result": result})
}

func (s *Service) handleChainBalance(w http.ResponseWriter, chain txsvc.Blockchain, address string) {
	bal, err := chain.GetBalance(address)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	jsonResp(w, 200, bal)
}

func (s *Service) handleChainUtxos(w http.ResponseWriter, r *http.Request, chain txsvc.Blockchain, address string) {
	minConf := 1
	if q := r.URL.Query().Get("minconf"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n >= 0 {
			minConf = n
		}
	}
	utxos, err := chain.ListUnspent(address, minConf)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if utxos == nil {
		utxos = []txsvc.UTXO{}
	}
	jsonResp(w, 200, map[string]any{
		"address": address,
		"count":   len(utxos),
		"utxos":   utxos,
	})
}

func (s *Service) handleChainValidate(w http.ResponseWriter, chain txsvc.Blockchain, address string) {
	info, err := chain.ValidateAddress(address)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	jsonResp(w, 200, info)
}

func (s *Service) handleChainHistory(w http.ResponseWriter, chain txsvc.Blockchain, address string) {
	entries, err := chain.GetHistory(address)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if entries == nil {
		entries = []txsvc.HistoryEntry{}
	}
	jsonResp(w, 200, map[string]any{
		"address": address,
		"count":   len(entries),
		"entries": entries,
	})
}

// handleChainSend signs and broadcasts a withdrawal. body:
// {"from":addr,"to":addr,"amount":baseUnits,"fee":baseUnitsOr0,"privateKey":"0x..."}
// Requires the X-Api-Key header matching LEGACYCOIN_API_KEY so that browser
// clients hitting the public nginx proxy cannot submit signed sends.
//
// The check is fail-closed on purpose. It used to be
// `if s.apiKey != "" && header != s.apiKey`, which meant an unset key opened
// the route to anyone who could reach the port. That is only safe while sends
// need a privateKey the caller already holds; now a send can be authorised
// purely by naming a node-wallet address as `from`, so an unset key would hand
// the node's whole balance to any caller. An unconfigured agent must refuse.
func (s *Service) handleChainSend(w http.ResponseWriter, r *http.Request, chain txsvc.Blockchain, address, coin string) {
	if r.Method != http.MethodPost {
		jsonErr(w, 405, "send requires POST")
		return
	}
	if s.apiKey == "" {
		jsonErr(w, 503, "send is disabled: LEGACYCOIN_API_KEY is not configured")
		return
	}
	if r.Header.Get("X-Api-Key") != s.apiKey {
		jsonErr(w, 401, "missing or invalid X-Api-Key")
		return
	}
	var req struct {
		From       string `json:"from"`
		To         string `json:"to"`
		Amount     int64  `json:"amount"`
		Fee        int64  `json:"fee"`
		PrivateKey string `json:"privateKey"`
		Wallet     string `json:"wallet"`
		All        bool   `json:"all"`
		SendAll    bool   `json:"sendAll"`
		Sweep      bool   `json:"sweep"`
		// BEP-20 extension: token amounts (8dp scale) ride as strings because
		// they overflow the int64 field, and the gas-price cap is optional.
		TokenAmount string `json:"tokenAmount"`
		GasPriceWei string `json:"gasPriceWei"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, 400, "invalid json")
		return
	}
	if req.From == "" {
		jsonErr(w, 400, "from is required")
		return
	}
	if address != "" && req.From != address {
		jsonErr(w, 400, "path/from address mismatch")
		return
	}
	// Optional node-wallet override: the registered chain is pinned to the
	// configured hot wallet, but a caller may need this one send to spend from a
	// different named wallet (e.g. the `users` float funding a withdrawal). The
	// node selects the source UTXOs, so only the wallet header changes.
	if req.Wallet != "" {
		lbtc, ok := chain.(*txsvc.LBTC)
		if !ok {
			jsonErr(w, 400, "wallet override is not supported for this coin")
			return
		}
		chain = lbtc.WithNodeWallet(req.Wallet)
	}
	all := req.All || req.SendAll || req.Sweep

	// BEP-20 path: token amounts are 8dp-scaled decimals too large for the
	// int64 request field (in wei scale 9.2 USDT already overflow int64), so
	// they travel as strings and are routed to the typed token transfer.
	var res any
	if strings.TrimSpace(req.TokenAmount) != "" {
		units, ok := new(big.Int).SetString(strings.TrimSpace(req.TokenAmount), 10)
		if !ok || !units.IsInt64() {
			jsonErr(w, 400, "invalid tokenAmount: expected an 8dp-scale decimal integer")
			return
		}
		gasCap := int64(0)
		if gp := strings.TrimSpace(req.GasPriceWei); gp != "" {
			v, ok := new(big.Int).SetString(gp, 10)
			if !ok || !v.IsInt64() {
				jsonErr(w, 400, "invalid gasPriceWei")
				return
			}
			gasCap = v.Int64()
		}
		tc, ok := chain.(txsvc.BEP20TokenChain)
		if !ok {
			jsonErr(w, 400, "coin does not support token transfers")
			return
		}
		r, err := tc.SignTokenTransfer(req.From, req.To, units.Int64(), gasCap, req.PrivateKey)
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		res = r
	} else {
		r, err := chain.SignAndSend(req.From, req.To, req.Amount, req.Fee, req.PrivateKey, all)
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		res = r
	}

	if s.db != nil {
		cur := strings.ToUpper(coin)
		if wid, werr := s.ensureWallet(cur, strings.ToLower(coin), req.From, "system", "hot", "", nil); werr != nil {
			log.Printf("audit: ensureWallet (%s): %v", req.From, werr)
		} else {
			amt := req.Amount
			s.logRequest(wid, nil, nil, "system", "send", clientIP(r), r.UserAgent(), "", extractTxHash(res), &amt,
				map[string]any{"from": req.From, "to": req.To, "fee": req.Fee, "coin": cur, "wallet": req.Wallet})
		}
	}

	jsonResp(w, 200, res)
}

// handleChainEstimate returns a dry-run fee estimate for a pending send. It is
// safe to expose without an API key: it never signs or broadcasts and reveals
// nothing beyond what balance/utxos already expose.
func (s *Service) handleChainEstimate(w http.ResponseWriter, r *http.Request, chain txsvc.Blockchain, address string) {
	if r.Method != http.MethodPost {
		jsonErr(w, 405, "estimate requires POST")
		return
	}
	var req struct {
		From       string `json:"from"`
		To         string `json:"to"`
		Amount     int64  `json:"amount"`
		PrivateKey string `json:"privateKey"`
		All        bool   `json:"all"`
		SendAll    bool   `json:"sendAll"`
		Sweep      bool   `json:"sweep"`
		// BEP-20 extension (same as the send route above).
		TokenAmount string `json:"tokenAmount"`
		GasPriceWei string `json:"gasPriceWei"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, 400, "invalid json")
		return
	}
	if req.From == "" {
		jsonErr(w, 400, "from is required")
		return
	}
	if address != "" && req.From != address {
		jsonErr(w, 400, "path/from address mismatch")
		return
	}
	if req.PrivateKey != "" {
		if pe, ok := chain.(txsvc.ProbeEstimator); ok {
			res, err := pe.EstimateWithKey(req.From, req.To, req.Amount, req.PrivateKey)
			if err != nil {
				jsonErr(w, 500, err.Error())
				return
			}
			jsonResp(w, 200, res)
			return
		}
	}
	// BEP-20 extension: token estimate rides on the string amount.
	if ta := strings.TrimSpace(req.TokenAmount); ta != "" {
		units, ok := new(big.Int).SetString(ta, 10)
		if !ok || !units.IsInt64() {
			jsonErr(w, 400, "invalid tokenAmount: expected an 8dp-scale decimal integer")
			return
		}
		gasCap := int64(0)
		if gp := strings.TrimSpace(req.GasPriceWei); gp != "" {
			v, ok := new(big.Int).SetString(gp, 10)
			if !ok || !v.IsInt64() {
				jsonErr(w, 400, "invalid gasPriceWei")
				return
			}
			gasCap = v.Int64()
		}
		tc, ok := chain.(txsvc.BEP20TokenChain)
		if !ok {
			jsonErr(w, 400, "coin does not support token transfers")
			return
		}
		res, err := tc.EstimateTokenTransfer(req.From, req.To, units.Int64(), gasCap, req.PrivateKey)
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		jsonResp(w, 200, res)
		return
	}
	est, ok := chain.(txsvc.Estimator)
	if !ok {
		jsonErr(w, 404, "coin does not support estimation")
		return
	}
	res, err := est.Estimate(req.From, req.To, req.Amount)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	jsonResp(w, 200, res)
}

func main() {
	dataDir := getEnv("LEGACYCOIN_DATADIR", "/data")
	host := getEnv("LEGACYCOIN_HOST", "0.0.0.0")
	port := getEnv("LEGACYCOIN_PORT", "8443")

	if err := os.MkdirAll(dataDir, 0700); err != nil {
		log.Fatalf("mkdir: %v", err)
	}

	svc := NewService(dataDir)

	signer := getEnv("LEGACYCOIN_SIGNER_URL", "http://127.0.0.1:8053")
	hotWallet := getEnv("LEGACYCOIN_HOT_WALLET", "exchange")
	svc.chains.Register(txsvc.NewLBTC(svc.rpcURL, svc.rpcUser, svc.rpcPass).SetNodeWallet(hotWallet).SetSignerURL(signer).SetCookieDir(dataDir))
	// Ravencoin: docker rvn-core (ravend, mainnet), static RPC creds —
	// /home/coin/rvn-core-server-docker. Node-owned addresses via the node
	// wallet; sends are signed by the node itself (SendTransaction).
	svc.chains.Register(txsvc.NewRVN(
		getEnv("RVN_RPC_URL", "http://127.0.0.1:8766"),
		getEnv("RVN_RPC_USER", ""),
		getEnv("RVN_RPC_PASSWORD", ""),
	).SetSignerURL(signer))
	svc.chains.Register(txsvc.NewKaspaRest("KAS", "https://api.kaspa.org").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewKaspaRest("GOR", "https://api.gor.forks.life").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewKaspaRest("BTM", "https://api.btm.forks.life").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewKaspaRest("BRICS", "https://api.brics.forks.life").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewKaspaRest("CAS", "https://api.cas.forks.life").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewKaspaRest("KASV2", "https://api.kasv2.forks.life").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewBitcoin("https://blockstream.info/api").SetSignerURL(signer))
	svc.chains.Register(txsvc.NewEtherscanReads("ETH", "1", getEnv("ETHERSCAN_API_KEY", "5QXTCSV96PXKCBGDHXT83R5DPAFTHGEBEZ")))
	svc.chains.Register(txsvc.NewEtherscanReads("ETH", "1", getEnv("ETHERSCAN_API_KEY", "5QXTCSV96PXKCBGDHXT83R5DPAFTHGEBEZ")))
	// USDT trades on BSC (BEP-20): Etherscan's free plan cannot read chainid 56,
	// so the chain talks to the public BSC RPC pool instead — and handles its
	// own signed transfers, which the read-only Etherscan driver never could.
	// The hot-wallet key file is read per send, so replacing the float means
	// swapping one file, not restarting the agent.
	const bscUSDTToken = "0x55d3983262b92601669CA127e6b2313b6d8bE13e"
	usdt := txsvc.NewBscErc20("USDT", getEnv("BSC_USDT_TOKEN", bscUSDTToken), 18).
		SetRPCs(strings.Split(getEnv("BSC_RPC_URLS", ""), ",")).
		SetHotKeyFile(getEnv("USDT_HOT_KEY_FILE", ""))
	svc.chains.Register(usdt)
	// Ethereum mainnet USDT (ERC-20). Отдельный символ, чтобы не смешивать с
	// BSC USDT: другой контракт, decimals=6 вместо 18 и газ в ETH. Ключ
	// hot-кошелька читается из файла на каждый send, поэтому замена ключа не
	// требует перезапуска агента.
	const ethUSDTToken = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
	usdtEth := txsvc.NewBscErc20("USDTETH", getEnv("ETH_USDT_TOKEN", ethUSDTToken), 6).
		SetRPCs(strings.Split(getEnv("ETH_RPC_URLS", ""), ",")).
		SetHotKeyFile(getEnv("ETH_USDT_HOT_KEY_FILE", "")).
		SetChainID(1).
		SetGasSymbol("ETH")
	svc.chains.Register(usdtEth)
	svc.chains.Register(txsvc.NewEtherscanReads("XHT", "1", getEnv("ETHERSCAN_API_KEY", "5QXTCSV96PXKCBGDHXT83R5DPAFTHGEBEZ")))
	svc.chains.Register(txsvc.NewSolanaReads("SOL"))
	svc.chains.Register(txsvc.NewSolanaReads("TRUMP"))
	svc.chains.Register(txsvc.NewTronReads("TRX"))

	http.HandleFunc("/api/generate-seed", svc.handleGenerateSeed)
	http.HandleFunc("/api/restore-wallet", svc.handleRestoreWallet)
	http.HandleFunc("/api/wallet/", svc.handleGetWallet)
	http.HandleFunc("/api/wallets", svc.handleListWallets)
	http.HandleFunc("/api/chain/", svc.handleChain)

	addrs := make([]string, 0, 2)
	for _, h := range strings.Split(host, ",") {
		if h = strings.TrimSpace(h); h != "" {
			addrs = append(addrs, h+":"+port)
		}
	}
	if len(addrs) == 0 {
		log.Fatalf("LEGACYCOIN_HOST=%q yields no listen address", host)
	}
	fmt.Println("========================================")
	fmt.Println("  legacycoreagent - Wallet API Service")
	fmt.Println("========================================")
	fmt.Printf("  Port:   %s\n", port)
	fmt.Printf("  Host:   %s\n", host)
	fmt.Printf("  Data:   %s\n", dataDir)
	fmt.Printf("  Listen: %s\n", strings.Join(addrs, ", "))
	fmt.Println("========================================")
	fmt.Println("  Endpoints:")
	fmt.Println("    POST /api/generate-seed")
	fmt.Println("    POST /api/restore-wallet")
	fmt.Println("    GET  /api/wallet/{name}")
	fmt.Println("    GET  /api/wallet/{name}/mnemonic")
	fmt.Println("    POST /api/wallet/{name}/newaddress")
	fmt.Println("    GET  /api/wallet/{name}/balance")
	fmt.Println("    GET  /api/wallet/{name}/balances")
	fmt.Println("    GET  /api/wallet/{name}/listunspent")
	fmt.Println("    GET  /api/wallets")
	fmt.Println("  Transaction Service (read-only):")
	fmt.Println("    GET  /api/chain/{coin}/balance/{address}")
	fmt.Println("    GET  /api/chain/{coin}/utxos/{address}?minconf=N")
	fmt.Println("    GET  /api/chain/{coin}/validate/{address}")
	fmt.Println("    GET  /api/chain/{coin}/history/{address}")
	fmt.Println("    POST /api/chain/{coin}/estimate (from,to,amount) -> fee/change")
	fmt.Println("    GET  /api/chain/{coin}/gasbalance/{address}  (BSC USDT: BNB wei + balance)")
	fmt.Println("    POST /api/chain/{coin}/send  BEP-20: {from,to,tokenAmount,gasPriceWei?,privateKey?}")
	fmt.Println("    POST /api/chain/{coin}/send     (requires X-Api-Key)")
	fmt.Println("========================================")

	for _, a := range addrs {
		go func(a string) {
			log.Printf("listening on %s", a)
			if err := http.ListenAndServe(a, nil); err != nil {
				log.Fatalf("listen %s: %v", a, err)
			}
		}(a)
	}
	select {}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
