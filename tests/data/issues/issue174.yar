rule test1
{
    meta:
        author = "author"
        md5 = 00000000000000000000000000000000
    strings:
        $b = "some_string"
    condition:
        $b
}

rule test2
{
    meta:
        max = 9223372036854775807
        min = -9223372036854775807
    condition:
        filesize < 1000000000000000000 and uint32(0) != 0x7FFFFFFFFFFFFFFF
}
