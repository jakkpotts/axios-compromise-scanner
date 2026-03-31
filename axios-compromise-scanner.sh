#!/usr/bin/env bash
# =============================================================================
# axios Supply Chain Compromise Scanner
# CVE: axios@1.14.1 / axios@0.30.4 + plain-crypto-js@4.2.1
# Date: 2026-03-31
# Reference: https://cybernews.com/security/axios-npm-critical-supply-chain-compromise/
#
# Checks for indicators of compromise from the axios npm supply chain attack
# where poisoned versions included a RAT via the plain-crypto-js dependency.
#
# Usage: chmod +x axios-compromise-scanner.sh && ./axios-compromise-scanner.sh
# Optional: ./axios-compromise-scanner.sh /path/to/scan (default: $HOME)
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

SCAN_ROOT="${1:-$HOME}"
COMPROMISED=0
WARNINGS=0
OS="$(uname -s)"

banner() {
    echo ""
    echo -e "${CYAN}${BOLD}=====================================================${NC}"
    echo -e "${CYAN}${BOLD}  axios Supply Chain Compromise Scanner${NC}"
    echo -e "${CYAN}${BOLD}  Poisoned versions: axios@1.14.1, axios@0.30.4${NC}"
    echo -e "${CYAN}${BOLD}  Malicious dep: plain-crypto-js@4.2.1${NC}"
    echo -e "${CYAN}${BOLD}=====================================================${NC}"
    echo -e "  Scan root: ${BOLD}${SCAN_ROOT}${NC}"
    echo -e "  Platform:  ${BOLD}${OS}${NC}"
    echo -e "  Date:      ${BOLD}$(date)${NC}"
    echo ""
}

pass() { echo -e "  ${GREEN}[CLEAN]${NC} $1"; }
fail() { echo -e "  ${RED}[COMPROMISED]${NC} $1"; COMPROMISED=$((COMPROMISED + 1)); }
warn() { echo -e "  ${YELLOW}[WARNING]${NC} $1"; WARNINGS=$((WARNINGS + 1)); }
info() { echo -e "  ${CYAN}[INFO]${NC} $1"; }
section() { echo ""; echo -e "${BOLD}── $1 ──${NC}"; }

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 1: Malicious dependency in node_modules
# ─────────────────────────────────────────────────────────────────────────────
check_plain_crypto_js() {
    section "Check 1: Malicious package (plain-crypto-js) in node_modules"
    local found
    found=$(find "$SCAN_ROOT" -type d -name "plain-crypto-js" 2>/dev/null || true)
    if [ -n "$found" ]; then
        fail "plain-crypto-js found on disk:"
        echo "$found" | while read -r dir; do
            echo -e "    ${RED}$dir${NC}"
        done
    else
        pass "plain-crypto-js not found in any node_modules"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 2: Compromised axios versions in lockfiles
# ─────────────────────────────────────────────────────────────────────────────
check_lockfiles() {
    section "Check 2: Compromised axios versions in lockfiles"
    local lockfiles
    lockfiles=$(find "$SCAN_ROOT" \( -name "package-lock.json" -o -name "yarn.lock" -o -name "pnpm-lock.yaml" \) 2>/dev/null || true)

    if [ -z "$lockfiles" ]; then
        info "No lockfiles found under $SCAN_ROOT"
        return
    fi

    local found_bad=0
    while IFS= read -r lockfile; do
        # Check for compromised versions or malicious dependency
        if grep -qE '"axios".*"1\.14\.1"|"axios".*"0\.30\.4"|plain-crypto-js|axios@1\.14\.1|axios@0\.30\.4' "$lockfile" 2>/dev/null; then
            fail "Compromised version or malicious dep found in: $lockfile"
            grep -nE '"axios".*"1\.14\.1"|"axios".*"0\.30\.4"|plain-crypto-js|axios@1\.14\.1|axios@0\.30\.4' "$lockfile" 2>/dev/null | head -5 | while read -r line; do
                echo -e "    ${RED}$line${NC}"
            done
            found_bad=1
        fi
    done <<< "$lockfiles"

    if [ "$found_bad" -eq 0 ]; then
        pass "No compromised axios versions found in any lockfile"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 3: Installed axios versions in node_modules
# ─────────────────────────────────────────────────────────────────────────────
check_installed_versions() {
    section "Check 3: Installed axios versions"
    local axios_pkgs
    axios_pkgs=$(find "$SCAN_ROOT" -path "*/node_modules/axios/package.json" 2>/dev/null || true)

    if [ -z "$axios_pkgs" ]; then
        info "No axios installations found under $SCAN_ROOT"
        return
    fi

    local found_bad=0
    while IFS= read -r pkg; do
        local version
        version=$(grep '"version"' "$pkg" 2>/dev/null | head -1 | sed 's/.*: *"//;s/".*//')
        if [ "$version" = "1.14.1" ] || [ "$version" = "0.30.4" ]; then
            fail "Compromised axios@$version at: $pkg"
            found_bad=1
        else
            info "axios@$version — $pkg"
        fi
    done <<< "$axios_pkgs"

    if [ "$found_bad" -eq 0 ]; then
        pass "All installed axios versions are safe"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 4: npm global installs
# ─────────────────────────────────────────────────────────────────────────────
check_npm_global() {
    section "Check 4: Global npm packages"
    if command -v npm &>/dev/null; then
        local global_axios
        global_axios=$(npm ls -g axios 2>/dev/null | grep axios || true)
        if echo "$global_axios" | grep -qE "1\.14\.1|0\.30\.4"; then
            fail "Compromised axios version installed globally: $global_axios"
        elif [ -n "$global_axios" ]; then
            info "Global axios: $global_axios"
        else
            pass "axios not installed globally"
        fi
    else
        info "npm not found, skipping global check"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 5: npm cache
# ─────────────────────────────────────────────────────────────────────────────
check_npm_cache() {
    section "Check 5: npm cache for compromised packages"
    if command -v npm &>/dev/null; then
        local cache_dir
        cache_dir=$(npm config get cache 2>/dev/null || echo "$HOME/.npm")
        local found
        found=$(find "$cache_dir" \( -path "*axios*1.14.1*" -o -path "*axios*0.30.4*" -o -path "*plain-crypto-js*" \) 2>/dev/null || true)
        if [ -n "$found" ]; then
            warn "Compromised package artifacts found in npm cache:"
            echo "$found" | while read -r f; do
                echo -e "    ${YELLOW}$f${NC}"
            done
            echo -e "    ${YELLOW}Run: npm cache clean --force${NC}"
        else
            pass "npm cache is clean"
        fi
    else
        info "npm not found, skipping cache check"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 6: macOS RAT binary (com.apple.act.mond)
# ─────────────────────────────────────────────────────────────────────────────
check_macos_rat() {
    section "Check 6: macOS RAT indicator (com.apple.act.mond)"
    if [ "$OS" != "Darwin" ]; then
        info "Not macOS, skipping"
        return
    fi

    local rat_paths=()
    local search_dirs=("/tmp" "/var/tmp" "/usr/local/bin" "/usr/local/sbin" "$HOME/Library/LaunchAgents" "$HOME/Library/Application Support" "/Library/LaunchAgents" "/Library/LaunchDaemons")
    while IFS= read -r f; do
        rat_paths+=("$f")
    done < <(find "${search_dirs[@]}" -name "com.apple.act.mond" -not -path "*/CoreSimulator/*" 2>/dev/null || true)

    if [ ${#rat_paths[@]} -gt 0 ]; then
        fail "macOS RAT binary found:"
        for p in "${rat_paths[@]}"; do
            echo -e "    ${RED}$p${NC}"
            ls -la "$p" 2>/dev/null | sed 's/^/    /'
        done
    else
        pass "macOS RAT binary (com.apple.act.mond) not found"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 7: Windows trojan (wt.exe in unexpected locations)
# ─────────────────────────────────────────────────────────────────────────────
check_windows_rat() {
    section "Check 7: Windows RAT indicator (wt.exe)"
    if [ "$OS" != "MINGW"* ] && [ "$OS" != "MSYS"* ] && [ "$OS" != "CYGWIN"* ]; then
        # Also check under WSL
        if [ ! -d "/mnt/c" ]; then
            info "Not Windows, skipping"
            return
        fi
    fi

    local suspicious_wt
    suspicious_wt=$(find /tmp /var/tmp "$HOME" -name "wt.exe" 2>/dev/null || true)
    if [ -n "$suspicious_wt" ]; then
        fail "Suspicious wt.exe found outside normal Windows Terminal path:"
        echo "$suspicious_wt" | while read -r f; do
            echo -e "    ${RED}$f${NC}"
        done
    else
        pass "No suspicious wt.exe found"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 8: Linux payload (/tmp/ld-py)
# ─────────────────────────────────────────────────────────────────────────────
check_linux_rat() {
    section "Check 8: Linux RAT indicator (/tmp/ld-py)"
    if [ -f "/tmp/ld-py" ]; then
        fail "Linux RAT payload found at /tmp/ld-py"
        ls -la /tmp/ld-py | sed 's/^/    /'
    else
        pass "/tmp/ld-py not found"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 9: Active C2 connections
# ─────────────────────────────────────────────────────────────────────────────
check_c2_connections() {
    section "Check 9: Active C2 connections (sfrclak[.]com)"
    local c2_domain="sfrclak"

    # Check active network connections
    local connections=""
    if command -v lsof &>/dev/null; then
        connections=$(lsof -i -nP 2>/dev/null | grep -i "$c2_domain" || true)
    elif command -v ss &>/dev/null; then
        connections=$(ss -tunap 2>/dev/null | grep -i "$c2_domain" || true)
    elif command -v netstat &>/dev/null; then
        connections=$(netstat -tunap 2>/dev/null | grep -i "$c2_domain" || true)
    fi

    if [ -n "$connections" ]; then
        fail "Active connection to C2 server detected!"
        echo "$connections" | while read -r line; do
            echo -e "    ${RED}$line${NC}"
        done
        echo -e "    ${RED}IMMEDIATE ACTION: Disconnect this system from the network${NC}"
    else
        pass "No active connections to known C2 domain"
    fi

    # DNS resolution check
    if command -v dig &>/dev/null; then
        local dns_check
        dns_check=$(dig +short "sfrclak.com" 2>/dev/null || true)
        if [ -n "$dns_check" ]; then
            info "C2 domain sfrclak.com resolves to: $dns_check"
        fi
    fi

    # Check /etc/hosts
    if grep -qi "$c2_domain" /etc/hosts 2>/dev/null; then
        warn "C2 domain found in /etc/hosts"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 10: Persistence mechanisms
# ─────────────────────────────────────────────────────────────────────────────
check_persistence() {
    section "Check 10: Persistence mechanisms"

    if [ "$OS" = "Darwin" ]; then
        # macOS LaunchAgents/Daemons
        local suspicious_agents
        for dir in "$HOME/Library/LaunchAgents" "/Library/LaunchAgents" "/Library/LaunchDaemons"; do
            if [ -d "$dir" ]; then
                while IFS= read -r plist; do
                    [ -z "$plist" ] && continue
                    if grep -ql "act\.mond\|sfrclak\|plain-crypto" "$dir/$plist" 2>/dev/null; then
                        fail "Suspicious LaunchAgent/Daemon: $dir/$plist"
                    fi
                done < <(ls "$dir" 2>/dev/null)
            fi
        done
        pass "No suspicious LaunchAgents/Daemons referencing known IOCs"

    elif [ "$OS" = "Linux" ]; then
        # Linux cron and systemd
        local crontab_check
        crontab_check=$(crontab -l 2>/dev/null | grep -iE "sfrclak|act\.mond|plain-crypto|ld-py" || true)
        if [ -n "$crontab_check" ]; then
            fail "Suspicious crontab entry: $crontab_check"
        else
            pass "No suspicious crontab entries"
        fi

        # systemd user services
        local systemd_sus
        systemd_sus=$(find "$HOME/.config/systemd" /etc/systemd -name "*.service" 2>/dev/null -exec grep -lE "sfrclak|act\.mond|plain-crypto|ld-py" {} \; || true)
        if [ -n "$systemd_sus" ]; then
            fail "Suspicious systemd service: $systemd_sus"
        else
            pass "No suspicious systemd services"
        fi
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 11: Recent npm install activity during compromise window
# ─────────────────────────────────────────────────────────────────────────────
check_npm_logs() {
    section "Check 11: npm install activity during compromise window"
    local npm_log="$HOME/.npm/_logs"
    if [ -d "$npm_log" ]; then
        # Compromise window: March 30, 2026 ~7pm UTC to ~10pm UTC
        local suspicious_logs
        suspicious_logs=$(find "$npm_log" -name "*.log" -newermt "2026-03-30" ! -newermt "2026-03-31" 2>/dev/null || true)
        if [ -n "$suspicious_logs" ]; then
            warn "npm install activity detected during compromise window (Mar 30 2026):"
            echo "$suspicious_logs" | while read -r log; do
                echo -e "    ${YELLOW}$log${NC}"
                grep -l "axios" "$log" 2>/dev/null && warn "  ^ This log references axios!"
            done
        else
            pass "No npm activity during the compromise window"
        fi
    else
        info "No npm logs directory found"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 12: Search for IOC strings in running processes
# ─────────────────────────────────────────────────────────────────────────────
check_running_processes() {
    section "Check 12: Suspicious running processes"
    local procs=""
    if command -v ps &>/dev/null; then
        procs=$(ps aux 2>/dev/null | grep -iE "act\.mond|sfrclak|plain-crypto|ld-py" | grep -v grep || true)
    fi

    if [ -n "$procs" ]; then
        fail "Suspicious process detected:"
        echo "$procs" | while read -r line; do
            echo -e "    ${RED}$line${NC}"
        done
    else
        pass "No suspicious processes running"
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 13: package.json files with caret ranges that could pull bad versions
# ─────────────────────────────────────────────────────────────────────────────
check_vulnerable_ranges() {
    section "Check 13: package.json files with vulnerable axios version ranges"
    local pkg_files
    pkg_files=$(find "$SCAN_ROOT" -name "package.json" -not -path "*/node_modules/*" 2>/dev/null || true)

    if [ -z "$pkg_files" ]; then
        info "No package.json files found"
        return
    fi

    while IFS= read -r pkg; do
        [ -z "$pkg" ] && continue
        # Look for axios with caret/tilde ranges that could resolve to bad versions
        local axios_entry
        axios_entry=$(grep '"axios"' "$pkg" 2>/dev/null | grep -vE '"[0-9]' || true)
        if echo "$axios_entry" | grep -qE '"\^1\.|"~1\.1[3-4]|"\^0\.30|"~0\.30'; then
            warn "Unpinned axios in $pkg: $axios_entry"
            echo -e "    ${YELLOW}Consider pinning to a specific safe version${NC}"
        fi
    done <<< "$pkg_files"
}

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 14: Sensitive directory access (what the RAT targets)
# ─────────────────────────────────────────────────────────────────────────────
check_sensitive_dirs() {
    section "Check 14: Sensitive directories that may have been exfiltrated"
    info "If compromised, rotate credentials in these locations:"

    local dirs=(".ssh" ".aws" ".azure" ".config/gcloud" ".env" ".npmrc" ".docker")
    for d in "${dirs[@]}"; do
        if [ -e "$HOME/$d" ]; then
            local mtime
            mtime=$(stat -c %Y "$HOME/$d" 2>/dev/null || stat -f %m "$HOME/$d" 2>/dev/null || echo "")
            if [ -n "$mtime" ]; then
                local now
                now=$(date +%s)
                local age=$(( (now - mtime) / 86400 ))
                if [ "$age" -le 2 ]; then
                    warn "$HOME/$d — modified within last 2 days"
                else
                    info "$HOME/$d — exists (last modified ${age}d ago)"
                fi
            else
                info "$HOME/$d — exists"
            fi
        fi
    done
}

# ─────────────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────────────
print_summary() {
    echo ""
    echo -e "${BOLD}=====================================================${NC}"
    if [ "$COMPROMISED" -gt 0 ]; then
        echo -e "${RED}${BOLD}  RESULT: COMPROMISE INDICATORS DETECTED ($COMPROMISED)${NC}"
        echo ""
        echo -e "${RED}  IMMEDIATE ACTIONS REQUIRED:${NC}"
        echo -e "${RED}  1. Disconnect this system from the network${NC}"
        echo -e "${RED}  2. Do NOT run npm install on this system${NC}"
        echo -e "${RED}  3. Rotate ALL credentials:${NC}"
        echo -e "${RED}     - npm tokens${NC}"
        echo -e "${RED}     - SSH keys (~/.ssh/)${NC}"
        echo -e "${RED}     - AWS/GCP/Azure credentials${NC}"
        echo -e "${RED}     - CI/CD secrets and API tokens${NC}"
        echo -e "${RED}     - Any values in .env files${NC}"
        echo -e "${RED}  4. Rebuild system from known good state${NC}"
        echo -e "${RED}  5. Audit CI/CD pipelines for unauthorized access${NC}"
    elif [ "$WARNINGS" -gt 0 ]; then
        echo -e "${YELLOW}${BOLD}  RESULT: NO COMPROMISE FOUND — $WARNINGS WARNING(S)${NC}"
        echo -e "${YELLOW}  Review warnings above and take precautionary steps.${NC}"
    else
        echo -e "${GREEN}${BOLD}  RESULT: SYSTEM APPEARS CLEAN${NC}"
    fi
    echo ""
    echo -e "  Safe axios versions: any version EXCEPT 1.14.1 and 0.30.4"
    echo -e "  Pin dependencies and avoid running npm update axios"
    echo -e "  until the axios team confirms full resolution."
    echo -e "${BOLD}=====================================================${NC}"
    echo ""
}

# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────
main() {
    banner
    check_plain_crypto_js
    check_lockfiles
    check_installed_versions
    check_npm_global
    check_npm_cache
    check_macos_rat
    check_windows_rat
    check_linux_rat
    check_c2_connections
    check_persistence
    check_npm_logs
    check_running_processes
    check_vulnerable_ranges
    check_sensitive_dirs
    print_summary
}

main "$@"
