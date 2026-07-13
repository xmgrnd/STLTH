#!/bin/bash

#Exits if error encountered
error_exit() {
    log "Installation failed $1"
    log "Please perform a manual installation"
    exit 1
}

#Displays a timestamped prefix for log messages
log() {
    echo "|$(date +'%H:%M:%S')| $1"
}

echo "  ____ _____ _   _____ _   _ "
echo " / ___|_   _| | |_   _| | | |"
echo " \___ \ | | | |   | | | |_| |"
echo "  ___) || | | |___| | |  _  |"
echo " |____/ |_| |_____|_| |_| |_|"
echo " Wireguard Configuration Script"
echo ""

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
        apt-get -qq install -y wireguard || error_exit "due to a Wireguard update fail."  
    else
        log "Installing Wireguard..."
        apt-get -qq install -y wireguard || error_exit "due to a Wireguard installation fail."
    fi
elif [[ $OS == "rocky" ]]; then
    if [[ $(dnf list --installed | grep -ic "wireguard-tools") -gt 0 ]]; then
        log "Wireguard is already installed. Attempting to update..."
        dnf upgrade -q upgrade -y wireguard-tools || error_exit "due to a Wireguard update fail."  
    else
        log "Installing Wireguard..."
        dnf -q install -y wireguard-tools || error_exit "due to a Wireguard installation fail."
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
        > /etc/wireguard/wg0.conf || error_exit "due to a Wireguard configuration file overwrite fail."
    fi
else
    touch /etc/wireguard/wg0.conf || error_exit "due to a Wireguard configuration file creation fail."
    log "Created Wireguard configuration file."
fi

