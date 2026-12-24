"""A signature whose answer is known, for the check a grange makes of its OpenSSL
at start (R8.2). It is a key entry made for release 1.1.0's example. The signed
text of a key entry has not changed since (R4.10), so it serves as it is: the
id it names was a grange's then and would be a lead agent's now. The keys were
made for the example and their private halves were not kept.
"""

GROUP = "default"
ID = "djp3"
KEY_SERIAL = 1

# The super user's public key the entry verifies against.
SUPERUSER_PUBLIC_KEY = (
    "ml-dsa-44:cMOt/or1PBK2cqrAaTAb+nJQHpw0ge9Ra2eTGGkcn9eANGVyjJ04ZcjJvK33xZcbg14iBQbU32p/NACqUQEoK7Ttcl"
    "ukNrsiho9AdaiGyxcSm2T4QXHH7ZLIbS2J2BexHFbHmzkBNu8atU/UDP3R5BpRSkYfy67b+fc5QeO+d3zMzRlSusdgwCiC/1bhzZ"
    "bZ0siDEZ2AucUwGAUB1wIhcSWXEGvDVsOXZezcw+VCu4Tq1LlCUdcACNSsrnJE50fghjyNcq/KVf/LsCIoS468n01dBNM7uVoGEI"
    "Tzp38H7Htp+6fN3rvUX1ZBfo1yBGJPrlslNFk1Riptxxn1mmHrvKdYwT5sOimS5BSwbWGN25UFVD7WtKV1tAWKBtbco+YArYm9cP"
    "3MzakPqSNG+E+5Po6oNXFk1puJLmqil3/EzOxANLoU/OFAatgLAsth91j/464w8WvpyNdGoKw/DfEk4KMozfHt9BD8tp4rqaFP2O"
    "CVRD0bzAyqpMrfRE1STjaU/WDgWip9umpTUQ4jcRCigLpXkimH+RWw4hgJhO74Vz0kKCWaJ+tPUbIxuHVvlw7KtMswVrFDTHdJG3"
    "vLGwmkS1VBDQ6ckoXI5JgbnNdoAVbU1e5qYvHjyZoE3WPivpceUdjrCU9WQS1+pvonMZW79O/wHj5ckgYQIutcqlAKnjwLKvYxCx"
    "A1Du0rNQOlnE/t/1xSKFDU51Iz+743d9JmVjOHCwu3AsOmhBjSNlRtrAIbJWAFiSA8X0/Pr069tvpVLxnLeijLmTiM+kHUZoVzHQ"
    "CphaDNkH9dravuOtuQLCAZc25f09+01MIfEIsZkzB/yGKOmuyma1cjreXp9TfMzYZoc4HJqmuySQsPsRwaksaPNDHQHXm1A4D+pg"
    "+jVpWQUe4VHc18gZEg/P5Bpa65H7qdJhsPywJvAJXXecVI+P0IocI3JylOEnNlp+mg5APpJhwbfm1/NPMw42PwVrpu3ngBsiBQ6d"
    "9zAN+bQ4+LuTuRVulLS4k2ewUJmkKugcyHpT8GnsYPfaRNKv19RvSFxMj9kTczPddJkMxXaVQ9LLteO1z+loBI7Tv00KxceAgIPm"
    "Ans7jUNGYYxm3DV82cNxutlUiLCUa5AKs3CaQSndhfjxCVw7VbkOVLEhCh+tGwwwy85hgWcWf6QkFu34UhGLvIOozUCaiaIcuPJj"
    "W+1Vo79Nmnm1cnlt6+2Ygx5uJySrutAHQP+b1C6Kfmv6vZvI+4UMqzdkB+3E7lKFG0QzIRqPgmwb32wnCqEgNtB6HNokuNLLj1qe"
    "lwT9Y8Ee9eHKjuzYLxirr8WRIiP7f8cF8FlrKvcJC3UrryJbZKsOHVwk8BK+lx5Np32XtNKKFs2eT6lUdqEEoUOpKs2yTR+SH9yc"
    "EZH/dDhrAZYBXN9IuBbnMrTJ62psp7avRQ+s6Lh6cXJBUoqy27Ga3ptrRHNoOLyP+J8S2QHeBh6wooVFUwW5j3VTQyxFjPykbQyf"
    "r2VtbiVry2qfdWtER0CTDCoGkW1or2QZzZ6Y3hIMZeHwqAMpY3xwBxv2+d+7ly0+NvtXMrpAd9HcVQpAWKej2eG7QbI63h6M/X92"
    "BPvyyyV1VN35UZCqrtzP2IKVO3056GINu4kruH/jUFc1NP4isTk08Mh0uAbx6uyGVTSahuK6GesKnaWDhXsv6cf/rrQhlYxTDcVr"
    "BXwDJaFdpIY08BDa8FhV6B8i55+wkTiSzyVXuS0VsWLa6RO+otaD/U3t0VAg=="
)

# signed.public_key: the grange's public key.
PUBLIC_KEY = (
    "ml-dsa-44:5FeAFZCdFf+oiEs1e5bBY3sQZcnsiMlplt/MKc8yBFvBcD+HT3+MK5YXKKI1+SrZQDOMdFlx69UoEEfPORCfhiKFvk"
    "2FbWa/BmnOyo2/mSO9qiGitEBGrnxGGH8H6HPCr7/ZcmpwNbw9CSDcw3IAXvTl46Qmdt2wf8ILGNo68myUmUBCjfq+CXDMrBnrwT"
    "7D81fDyM2xI4fWkONmv8UuwqElSDmnu1VvsV7I6Lcxms45kVjJ+Si1KW/bmKvZ8uFjoHcohVsW6uvzpsQKn9hPsiRXLn1Rle7nbK"
    "Oh8ikOrnHRvKd5PGLNDaTJtf9uZdsfbIl+zCQ4hwfiYtidIA7956iT6n52PEn3URTFCN0WSlCBeoIPcxzUNCRzOeB5pOHcnT3/3P"
    "3onpqFEyZs8QqR+epmMERheZvi9o9aix8Eux9LLAmPeFu2UMpHkhsQWyFr2Xzf+FvW9nNz/t0TUQ+kwXnYBKB8sLNb0oV/OFUcJ6"
    "ftlzMrd40giis3FbVOUhBanpXPcpk72byvDJOM6cYV2LynuzVQrAHLMfPVvbAQUgbnXvBVNUi8RZRhlsXWvWvWS0D4Ho7z97dfRZ"
    "Q7hlEXLErBYZ2KZE1n1R3wtB34vj8FUkJvuQs4oAiLEG4HnGgslQyw0Ww6FmO3+qvzgVyoLFmIv116dK2L1loK7foVNd+HbfiQQb"
    "EzECRsMwSI98IV0jbjFUlFCHUoi/mBw58b61fNS3l0S5MKOe/r9mbfQPbWaWix62p37zrc32AFs6apIgJol7C8q9RtF2cH6N8K6L"
    "ETpW6iJ7lQDZePCYsxV6nrVka373renUQ07ftoNY85tGeycPWiXAxagGzUcfRj37Sdbrn1UF9bYaIuCaRwBxYrx2OuTe+PzKibu/"
    "3y59NK3n1P3DjPmwYpwmQD2cN+/XXNjS0MsItJSFiGgPjlubZ7g3tML3kbenHvSU1C1Ms1eaNF4g51Dh+kEWy/35VuM44ARWpkcu"
    "+FdHPnlmOc8Oh2SjRSru+rs+Uosps+/zjuZBBG9PbgXZnPHICzGNSeChx4rVmtwS9/C5zgDC6DEgzRn254dSqRBL5RzqCp8VHrdL"
    "gP6RxF0c8Mgj8NIrXaU9HKfoiHDme/Yd+l54nfWVtGM9PxE+2kUa16hd/yqyO7wKeOSwOuWXBVLZ3lAQAZxxl50xuZJpg6kwsx6N"
    "ph78xwmSKpoIc2jdzNJA9m04y6XjUpOs9C126L7cNQuLApO33iLyZS+6g4hYNIXqxR7Y8GSdFwPF/X1ceK0lkPRsh5OvMTpiU4NR"
    "wniof9O1RgiPYB+6n3R56B3u/OPvjH6Ak2ROzLFPnnpaGCtEKBBhAnImtptzxBwFRxmmhHg3yOHhFpL1gVW08MT81+BtUV2nb4v0"
    "1nCDHAIk+ysogNS+Hyz9zgTSLGMh8XYJxDuqp+15z6ISWe3QwOt4xrnWj5mJsqm/+sprLUnCmeOh+Rnlb+pSx0+SJqV7Ivh0Myv/"
    "B4DpeQZD7rW0yCsrEpthhaYfSWgmktNH4AWfZOB37t+YPJreSUI53sifjbIqZT0np0t6PG9ZDewNAEDUkKE2NEgzBday3PeiDDXn"
    "Am2l189XX+IJOid9aobcVryCp6YiSOcmscE91IHdWmVLXp8HiAXNPJggEohO5RbunE9XzFPv41iL4NWQ8zZnO9WpINZQTd9LATcH"
    "pyrqIkIVajCbAR8rKZmu40ddkwa4ajZ13iF7rJ6Nf2Wd83coVirB3dDxpUpg=="
)

# sig: the super user's signature.
SIG = (
    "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"
    "lq+wzPkAAAAAAAAAAAAAABUjN0U="
)
