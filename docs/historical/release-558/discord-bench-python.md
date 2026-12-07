**iSH-AOK 557 → 558: Python microbenchmark** — ms, lower is better (557->558)
```
Device         Guest    fib       method      dict          str
M4 iPad Pro    x86_64   338->87   1338->373   3366->1064    1965->554
M4 iPad Pro    i386     182->119  764->510    1800->1264    1582->1232
M4 iPad Pro    arm64    90->93    397->404    1058->1078    615->658
M4 iPad Pro    riscv64  95->95    469->469    1297->1368    905->919

A10X iPad Pro  x86_64   787->336  4689->1939  13716->6886   5647->3207
A10X iPad Pro  i386     446->330  2831->2010  10319->8509   3780->3161
A10X iPad Pro  arm64    226->226  1289->1355  5702->5623    2524->2561
A10X iPad Pro  riscv64  253->264  1857->2016  5661->5692    2346->2367

iPhone 12      x86_64   574->175  2287->739   4634->2051    2252->905
iPhone 12      i386     389->280  1519->1146  3350->2448    2343->1897
iPhone 12      arm64    149->155  600->637    1351->1409    640->643
iPhone 12      riscv64  166->169  804->823    2112->2199    1368->1412
```
x86_64 Python is 2-4x faster, i386 1.2-1.5x; arm64 and riscv64 are within a few percent of 557.
