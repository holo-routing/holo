"""Prepare the full-table benchmark from a RIPE RIS TABLE_DUMP_V2 and VRP CSVs."""
import argparse
import collections
import csv
import gzip
import ipaddress
import lzma
import pathlib
import struct


def records(stream):
    while header := stream.read(12):
        _, kind, subtype, size = struct.unpack(">IHHI", header)
        data = stream.read(size)
        if kind == 13:
            yield subtype, data


def peers(data):
    pos = 6 + int.from_bytes(data[4:6], "big")
    count = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    for _ in range(count):
        flags = data[pos]
        pos += 5
        end = pos + (16 if flags & 1 else 4)
        addr = ipaddress.ip_address(data[pos:end])
        pos = end + (4 if flags & 2 else 2)
        yield addr, int.from_bytes(data[end:pos], "big")


def path_attributes(attrs):
    parts = []
    pos = 0
    while pos < len(attrs):
        flags, kind = attrs[pos:pos + 2]
        size = 2 if flags & 16 else 1
        length = int.from_bytes(attrs[pos + 2:pos + 2 + size], "big")
        end = pos + 2 + size + length
        # MRT stores MP_REACH in abbreviated form. Both next hops are
        # assigned by the lab when importing the recorded path attributes.
        if kind not in (3, 14, 15):
            parts.append(attrs[pos:end])
        pos = end
    return b"".join(parts)


def table(args):
    chosen = dict(zip((2, 4), args.peers)) if args.peers else {}
    counts = collections.Counter()
    paths = {}
    with gzip.open(args.dir / "bview.gz", "rb") as stream:
        out = (args.dir / "prefixes.tsv").open("w") if chosen else None
        for subtype, data in records(stream):
            if subtype == 1:
                index = list(peers(data))
            if subtype not in (2, 4):
                continue
            bits = data[4]
            end = 5 + (bits + 7) // 8
            pos = end + 2
            for _ in range(int.from_bytes(data[end:pos], "big")):
                peer, _, size = struct.unpack_from(">HIH", data, pos)
                pos += 8
                if not chosen:
                    counts[peer, subtype] += 1
                elif chosen[subtype] == peer:
                    width = 4 if subtype == 2 else 16
                    addr = ipaddress.ip_address(data[5:end].ljust(width, b"\0"))
                    path = path_attributes(data[pos:pos + size])
                    path_id = paths.setdefault(path, len(paths))
                    print(f"{addr}/{bits}\t{path_id}", file=out)
                    break
                pos += size
    if chosen:
        out.close()
        with (args.dir / "attributes.txt").open("w") as out:
            for path in paths:
                print(path.hex(), file=out)
    else:
        for i, peer in enumerate(index):
            print(i, *peer, counts[i, 2], counts[i, 4])


def vrps(directory):
    unique = set()
    for tal in ("ripencc", "arin", "afrinic", "lacnic", "apnic"):
        with lzma.open(directory / (tal + ".xz"), "rt") as source:
            for row in csv.DictReader(source):
                unique.add((row["IP Prefix"], int(row["ASN"][2:]), int(row["Max Length"])))
    with (directory / "vrps.tsv").open("w") as out:
        for record in sorted(unique):
            print(*record, sep="\t", file=out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dir", type=pathlib.Path)
    parser.add_argument("--peers", nargs=2, type=int, metavar=("V4", "V6"))
    parser.add_argument("--vrps", action="store_true")
    args = parser.parse_args()
    if args.vrps:
        vrps(args.dir)
    else:
        table(args)
