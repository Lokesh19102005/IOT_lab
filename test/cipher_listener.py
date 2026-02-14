import socket
import ssl
import sys
import os

# Import our cert generator
try:
    import generate_cert
except ImportError:
    pass

def ensure_certificates():
    """
    Checks if server.crt and server.key exist.
    If not, tries to generate them using generate_cert.py module.
    """
    cert_file = "server.crt"
    key_file = "server.key"
    
    if os.path.exists(cert_file) and os.path.exists(key_file):
        return cert_file, key_file
    
    print("Certificates not found. Generating self-signed certificate...")
    try:
        if 'generate_cert' in sys.modules:
            generate_cert.generate_self_signed_cert(cert_file, key_file)
            return cert_file, key_file
        else:
            print("Error: generate_cert module missing and no certificates found.")
            sys.exit(1)
    except Exception as e:
        print(f"Failed to generate certificates: {e}")
        sys.exit(1)

def start_server(expected_client_ip, port):
    cert_file, key_file = ensure_certificates()
    
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    
    try:
        context.set_ciphers('ALL:COMPLEMENTOFDEFAULT')
    except:
        context.set_ciphers('ALL')
        
    bind_socket = socket.socket()
    # Always listen on all interfaces so the external device can reach us
    bind_socket.bind(('0.0.0.0', port))
    bind_socket.listen(5)
    
    print(f"\n[+] Server listening on 0.0.0.0:{port}")
    if expected_client_ip:
        print(f"[+] Waiting for specific connection from: {expected_client_ip}")
    else:
        print(f"[+] Waiting for any connection...")
        
    print("(Press Ctrl+C to stop)")
    
    try:
        while True:
            newsocket, fromaddr = bind_socket.accept()
            client_ip = fromaddr[0]
            
            # Filter connection if a specific IP was requested
            if expected_client_ip and client_ip != expected_client_ip:
                print(f"[!] Ignoring connection from {client_ip} (Waiting for {expected_client_ip})")
                newsocket.close()
                continue
                
            print(f"\n[!] Connection accepted from {client_ip}")
            
            try:
                conn = context.wrap_socket(newsocket, server_side=True)
                shared = conn.shared_ciphers()
                
                print(f"[+] Handshake Successful with {client_ip}")
                print(f"[+] Selected Cipher: {conn.cipher()}")
                
                if shared:
                    print(f"\n[+] Cipher Suites offered by Client ({client_ip}):")
                    # shared_ciphers returns the list of ciphers common to both.
                    # Since we enabled ALL locally, this effectively reveals the Client's support.
                    for c in shared:
                        print(f"  - {c[0]} (bits: {c[2]})")
                else:
                    print("[-] No cipher list captured.")
                    
                conn.shutdown(socket.SHUT_RDWR)
                conn.close()
                print("\n[+] Waiting for next connection...")
                
            except ssl.SSLError as e:
                print(f"[-] SSL Handshake Failed with {client_ip}: {e}")
            except Exception as e:
                print(f"[-] Error: {e}")
                
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        bind_socket.close()

def main():
    expected_client_ip = None
    port = 443
    
    # Usage: python cipher_listener.py [CLIENT_IP] [PORT]
    args = sys.argv[1:]
    
    for arg in args:
        if "." in arg: 
            expected_client_ip = arg
        elif arg.isdigit():
            port = int(arg)
            
    start_server(expected_client_ip, port)

if __name__ == "__main__":
    main()
