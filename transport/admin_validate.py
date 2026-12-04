"""Validate staged cert/key and configured hostname for certificate renewal."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from transport.server import Config, config_generation, load_config, tls_context, validate_config_data

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", type=Path)
    parser.add_argument("certificate_arg", nargs="?", type=Path)
    parser.add_argument("private_key_arg", nargs="?", type=Path)
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--private-key", type=Path)
    parser.add_argument("--hostname")
    parser.add_argument("--generation", action="store_true")
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--json-generation", action="store_true")
    parser.add_argument("--config-json", type=Path)
    args = parser.parse_args(argv)
    certificate = args.certificate or args.certificate_arg
    private_key = args.private_key or args.private_key_arg

    if args.check_config and args.config is not None:
        cfg = load_config(args.config)
        tls_context(cfg)
        if args.generation or args.json_generation:
            print(json.dumps({"generation": config_generation(cfg),
                              "hostname": cfg.public_hostname, "tcp_port": cfg.tcp_port}))
        return 0

    if args.config_json is not None:
        cfg = validate_config_data(args.config_json.read_bytes(), certificate=certificate,
                                   private_key=private_key)
        if args.json_generation:
            print(json.dumps({"generation": config_generation(cfg),
                              "hostname": cfg.public_hostname, "tcp_port": cfg.tcp_port}))
        return 0

    if args.config is not None and certificate is not None and private_key is not None:
        cfg = validate_config_data(args.config.read_bytes(), certificate=certificate,
                                   private_key=private_key)
    elif args.config is not None and certificate is None and private_key is None:
        cfg = load_config(args.config)
        tls_context(cfg)
    elif args.config is None and certificate is not None and private_key is not None:
        cfg = Config("installer-validation", {}, tls_cert=str(certificate),
                     tls_key=str(private_key), public_hostname=args.hostname or "")
        tls_context(cfg)
    else:
        parser.error("provide CONFIG with optional certificate/key overrides, or both certificate and private key")
    if args.generation or args.json_generation:
        print(json.dumps({"generation": config_generation(cfg),
                          "hostname": cfg.public_hostname, "tcp_port": cfg.tcp_port}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
