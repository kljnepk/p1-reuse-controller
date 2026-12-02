# External components and data

The project license and the existing NOTICE apply as specified in those files. The following components retain their own terms.

| Component | Origin and version | Conditions and local record |
| --- | --- | --- |
| Python argparse used as an experimental target | CPython v3.12.14, `Lib/argparse.py`, SHA-256 `7cc582dcb3b76e2c957f78a3f74e9809d6c311d6aab7bcaa2c9954d0cbff5f30`. The shipped file is byte-identical to upstream. | Preserve source authorship and the supplied [CPython license](r016/RDZEN_R004/vendor/LICENSE_CPYTHON.txt), [Apache license](r016/RDZEN_R004/vendor/LICENSE_APACHE_2.txt) and [origin note](r016/RDZEN_R004/vendor/POCHODZENIE.txt). [Official source](https://github.com/python/cpython/blob/v3.12.14/Lib/argparse.py) |
| Poznań public transport schedule | Zarząd Transportu Miejskiego w Poznaniu, `20261117_20261130.zip`. Valid 17–30 November 2026. Last modification in the source catalogue was 16 November 2026 at 12:05:33. | The original feed is redistributed unchanged at `r016/POMIAR_R006/GTFS.zip`. SHA-256 of both the local file and the supplier's download is `ce5a7492dc343501cd559419ad085bfb4eee84a9c0bc66872f7cbd925c97d287`. The benchmark reads its CSV tables and builds a temporary index. The resulting measurements and index are derived outputs. Attribute the source and report updates and processing when reusing the data. [Terms](https://www.ztm.poznan.pl/otwarte-dane/dla-deweloperow/) · [Dated catalogue](https://www.ztm.poznan.pl/otwarte-dane/gtfsfiles/) · [Exact feed](https://www.ztm.poznan.pl/pl/dla-deweloperow/getGTFSFile/?file=20261117_20261130.zip) |

CPython, SQLite and Git are supplied by the user's environment. No third-party Python distributions are required to run the public R016 profiles. The example Git history is generated from eight single-line public inputs by the source in this repository.

