#!/bin/bash

#Exits if error encountered
error_exit() {
    log "Installation failed $1"
    log "Please perform a manual installation"
    exit 1
}

#Displays a timestamped prefix for log messages
log() {
    printf "|$(date +'%H:%M:%S')| $1\n"
}

#Displays a warning message
warn() {
    printf "[!] $1\n"
}


printf "  ____ _____ _   _____ _   _    \n"
printf " / ___|_   _| | |_   _| | | |   \n"
printf " \___ \ | | | |   | | | |_| |   \n"
printf "  ___) || | | |___| | |  _  |   \n"
printf " |____/ |_| |_____|_| |_| |_|   \n"
printf " Wireguard configuration script \n"    
printf "         for servers.           \n"
printf "\n"

#Root check
if [[ $EUID -ne 0 ]]; then
    error_exit "because the script requires root privileges."
fi

source /etc/os-release
OS=$ID
VERSION=$VERSION_ID

#OS check
if [[ "$OS" =~ (ubuntu|debian|rocky) ]]; then
    log "Detected OS: $OS"
else
    error_exit "due to an unsupported OS: $OS"
fi

#Version check
if [[ $OS == "ubuntu" ]] && awk -v ver="$VERSION" 'BEGIN {exit !(ver >= 24.04)}'; then
    log "Detected OS version: $VERSION"
elif [[ $OS == "debian" ]] && awk -v ver="$VERSION" 'BEGIN {exit !(ver >= 12)}'; then
    log "Detected OS version: $VERSION"
elif [[ $OS == "rocky" ]] && awk -v ver="$VERSION" 'BEGIN {exit !(ver >= 10)}'; then
    log "Detected OS version: $VERSION"
else
    error_exit "due to an unsupported OS version: $VERSION"
fi

#Wireguard installation
if [[ $OS =~ (ubuntu|debian) ]]; then
    log "Updating package lists..."
    apt-get -qq update || error_exit "because of a package update fail."
    if [[ $(apt list --installed | grep -ic "wireguard") -gt 0 ]]; then
        log "Wireguard is already installed. Attempting to update..."
        apt-get -qq install -y wireguard curl || error_exit "due to a required packagesupdate fail."  
    else
        log "Installing Wireguard..."
        apt-get -qq install -y wireguard curl || error_exit "due to a required packages installation fail."
    fi
elif [[ $OS == "rocky" ]]; then
    if [[ $(dnf list --installed | grep -ic "wireguard-tools") -gt 0 ]]; then
        log "Wireguard is already installed. Attempting to update..."
        dnf upgrade -q upgrade -y wireguard-tools curl|| error_exit "due to a required packages update fail."  
    else
        log "Installing Wireguard..."
        dnf -q install -y wireguard-tools curl || error_exit "due to required packages installation fail."
    fi
fi
log "Wireguard has been installed successfully."

#Setting up
#Generating keys
log "Generating Wireguard keys."
if [ -f "/etc/wireguard/privatekey" ] && [ -f "/etc/wireguard/publickey" ]; then
    log "Wireguard keys already exist. Skipping key generation."
else
    wg genkey | tee /etc/wireguard/privatekey | wg pubkey > /etc/wireguard/publickey || error_exit "due to a Wireguard key generation fail."
    log "Keys generated."
fi

#Creating config file
if [ -f /etc/wireguard/wg0.conf ]; then
    log "Wireguard configuration file already exists. Do you want to overwrite it? (y/n)"
    read -r response
    if [[ ! "$response" =~ ^[Yy]$ ]]; then
        log "Skipping configuration file creation."
        exit 0
    else
        if wg show wg0 > /dev/null 2>&1; then
            wg-quick down wg0 > /dev/null 2>&1 || error_exit "due to a Wireguard interface deactivation fail."
            log "An active Wireguard interface was detected and has been deactivated."
        fi
        log "Purging Wireguard configuration file."
        > /etc/wireguard/wg0.conf || error_exit "due to a Wireguard configuration file overwrite fail."
    fi
else
    touch /etc/wireguard/wg0.conf || error_exit "due to a Wireguard configuration file creation fail."
    log "Created Wireguard configuration file."
fi

#Gathering info for config file
PRIVATE_KEY=$(cat /etc/wireguard/privatekey) || error_exit "due to a Wireguard private key read fail."
PUBLIC_KEY=$(cat /etc/wireguard/publickey) || error_exit "due to a Wireguard public key read fail."
OUTPUT_INTERFACE=$(ip route | awk '/^default/ {print $5}' | head -n 1) || error_exit "due to a default network interface read fail."
PUBLIC_ADDRESS=$(curl -s -4 ifconfig.me) || PUBLIC_ADDRESS="Unable to retrieve public IP address"

while [[ ! "$TUNNEL_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; do
    read -p "> Enter the server's private tunnel IPv4 address (Default: 10.0.0.253/30): " TUNNEL_IP
    if [ -z "$TUNNEL_IP" ]; then
        TUNNEL_IP="10.0.0.253/30"
        log "Using default tunnel IP: $TUNNEL_IP"
    elif [[ ! "$TUNNEL_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then
        log "Invalid IPv4 address format. Please try again."  
    fi
done

while [[ ! "$LISTEN_PORT" =~ ^([0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$ ]]; do
    read -p "> Enter the server's port (Default: 51820): " LISTEN_PORT
    if [ -z "$LISTEN_PORT" ]; then
        LISTEN_PORT="51820"
        log "Using default WireGuard listen port: $LISTEN_PORT"
    elif [[ ! "$LISTEN_PORT" =~ ^([0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$ ]]; then
        log "Invalid port format. Please try again."
    fi
done


#Updating config file
cat <<EOF | sudo tee /etc/wireguard/wg0.conf > /dev/null || error_exit "due to a Wireguard configuration file write fail."
[Interface]
PrivateKey = $PRIVATE_KEY
ListenPort = $LISTEN_PORT
Address = $TUNNEL_IP
SaveConfig = true
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o $OUTPUT_INTERFACE -j MASQUERADE;
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o $OUTPUT_INTERFACE -j MASQUERADE;
EOF

#enabling IP forwarding 
if [[ $(cat /proc/sys/net/ipv4/ip_forward) -eq 1 ]]; then
    log "IP forwarding is already enabled."
else
    sysctl -qw net.ipv4.ip_forward=1 || error_exit "due to a sysctl configuration write fail."
    echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-wireguard-forwarding.conf > /dev/null || error_exit "due to a sysctl persistent configuration write fail."
    log "IP forwarding has been enabled."
fi

#Enabling interface
wg-quick up wg0 > /dev/null 2>&1 || error_exit "due to a Wireguard interface activation fail."
log "Wireguard interface has been activated successfully."

#Creating JSON file with config 
if [ -f ./wg0_server_info.json ]; then
     log "Wireguard configuration JSON file already exists. Purging..."
    > ./wg0_server_info.json || error_exit "due to a Wireguard configuration JSON file purge fail."
else
    touch ./wg0_server_info.json || error_exit "due to a JSON configuration file creation fail."
    log "JSON configuration file created."
fi

#Appending info to json file
cat <<EOF | sudo tee ./wg0_server_info.json > /dev/null || error_exit "due to a Wireguard configuration JSON file write fail."
{
    "server_public_key": "$PUBLIC_KEY",
    "server_address": "$PUBLIC_ADDRESS",
    "listen_port": "$LISTEN_PORT",
}
EOF

#Printing information for client/bridge setup
printf "\n"
warn "The information required to establish a connection has been saved to wg0_server_info.json."
warn "Interface setup complete."
warn "SERVER PUBLIC KEY: $PUBLIC_KEY"
warn "SERVER ADRESS: $PUBLIC_ADDRESS:$LISTEN_PORT"
warn "To establish a connection, gather the public key of the client and client's tunnel IP address and apply to the following command:"
warn '"wg set wg0 peer <CLIENT_PUBLIC_KEY> allowed-ips <CLIENT_TUNNEL_IP_ADDRESS>"'



