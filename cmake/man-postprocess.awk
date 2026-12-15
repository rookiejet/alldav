# Post-process lowdown man output: prepend a .TH header (lowdown 3.2
# emits none for -t man) and drop the redundant .LP that lowdown
# puts directly after each .SH (mandoc lint: paragraph macro after
# section header). Usage: awk -v name=FOO -f man-postprocess.awk in.1.raw
BEGIN { printf ".TH %s 1 2026-12-15 alldav \"alldav User Commands\"\n", name }
$0 == ".LP" && prev ~ /^\.SH/ { next }
{ print; prev = $0 }
