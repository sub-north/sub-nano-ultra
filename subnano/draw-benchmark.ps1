Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$dataPath = Join-Path $root 'subnano/results/gate-ultra/result.json'
$pngPath = Join-Path $root 'subnano/results/subnano-ultra-benchmark.png'
$data = Get-Content $dataPath -Raw | ConvertFrom-Json

$builds = @(
    @{key='SubNano Rust'; label='SubNano Rust'; color='#b07a2a'},
    @{key='SubNano C++'; label='SubNano C++'; color='#3f8a6e'},
    @{key='SubNano Ultra'; label='SubNano Ultra (hybrid)'; color='#bd331e'}
)
foreach ($b in $builds) {
    $rows = @($data.behavior.($b.key) | Where-Object { $_.function })
    if ($rows.Count -ne 6 -or @($rows | Where-Object { -not $_.passed }).Count -ne 0) {
        throw "Behavior rows missing or failed for $($b.key)"
    }
}

$canvas = [Drawing.Bitmap]::new(1600, 680)
$g = [Drawing.Graphics]::FromImage($canvas)
$g.SmoothingMode = 'AntiAlias'
$g.TextRenderingHint = 'AntiAliasGridFit'
function Brush($color) { [Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml($color)) }
$ink = Brush '#18212d'
$muted = Brush '#526174'
$grid = [Drawing.Pen]::new([Drawing.ColorTranslator]::FromHtml('#dce4ed'))
function Label($text, $x, $y, $size, $color, [bool]$bold = $false) {
    $style = if ($bold) { [Drawing.FontStyle]::Bold } else { [Drawing.FontStyle]::Regular }
    $font = [Drawing.Font]::new('Segoe UI', $size, $style, [Drawing.GraphicsUnit]::Pixel)
    $g.DrawString($text, $font, $color, [float]$x, [float]$y)
    $font.Dispose()
}
function Total($build, $metric) { return $data.summary.$build.total.$metric }
function SizeKiB($build) { return $data.binaries.$build.size_bytes / 1000.0 }

$g.Clear([Drawing.ColorTranslator]::FromHtml('#ffffff'))
$times = [char]0x00D7
$g.FillRectangle((Brush '#bd331e'), 54, 49, 36, 5)
Label 'SubNano Ultra benchmark' 102 38 19 $muted $true
Label 'SubNano Rust vs C++ vs Ultra' 52 76 42 $ink $true
Label 'Six verified x64 PE fixture functions, one pinned CPU core. All three builds passed 6/6 recompile-and-compare checks.' 55 139 20 $muted

$rustWall = Total 'SubNano Rust' 'median_total_wall_s'
$cppWall = Total 'SubNano C++' 'median_total_wall_s'
$ultraWall = Total 'SubNano Ultra' 'median_total_wall_s'
$ultraMem = Total 'SubNano Ultra' 'max_peak_job_mib'
$cppMem = Total 'SubNano C++' 'max_peak_job_mib'
$rustMem = Total 'SubNano Rust' 'max_peak_job_mib'
$ultraSize = SizeKiB 'SubNano Ultra'
$cppSize = SizeKiB 'SubNano C++'
$rustSize = SizeKiB 'SubNano Rust'
$headline = @(
    @{value=('{0:0.00}{1}' -f ($rustWall / $ultraWall), $times); description=('Ultra vs Rust wall time; {0:0.00}{1} vs C++' -f ($cppWall / $ultraWall), $times); color=(Brush '#bd331e')},
    @{value=('{0:0.0} / {1:0.0} / {2:0.0}' -f $ultraMem, $cppMem, $rustMem); description='MiB peak memory, Ultra / C++ / Rust'; color=$ink},
    @{value=('{0:0} / {1:0} / {2:0} KB' -f $ultraSize, $cppSize, $rustSize); description='binary size, Ultra / C++ / Rust'; color=$ink}
)
for ($i = 0; $i -lt 3; $i++) {
    $x = 54 + $i * 510
    Label $headline[$i].value $x 184 44 $headline[$i].color $true
    Label $headline[$i].description ($x+2) 242 16 $muted
}
$g.DrawLine($grid, 55, 284, 1545, 284)

$panels = @(
    @{title='Wall time'; max=0.10; step=0.02; unit='s'; get={param($b) Total $b 'median_total_wall_s'}},
    @{title='CPU time'; max=0.08; step=0.02; unit='s'; get={param($b) Total $b 'median_total_cpu_s'}},
    @{title='Peak committed memory'; max=4; step=1; unit='MiB'; get={param($b) Total $b 'max_peak_job_mib'}},
    @{title='Binary size'; max=800; step=200; unit='KiB'; get={param($b) SizeKiB $b}}
)
for ($i = 0; $i -lt 4; $i++) {
    $p = $panels[$i]
    $x = 55 + $i * 385
    $barMax = 285
    Label $p.title $x 304 21 $ink $true
    $ticks = [int][Math]::Round($p.max / $p.step)
    for ($t = 0; $t -le $ticks; $t++) {
        $tickVal = $t * $p.step
        $tx = $x + $barMax * $tickVal / $p.max
        $g.DrawLine($grid, [float]$tx, 372, [float]$tx, 500)
        $tickText = if ($p.step -lt 0.05) { '{0:0.00}' -f $tickVal } elseif ($p.step -lt 1) { '{0:0.0}' -f $tickVal } else { '{0:0}' -f $tickVal }
        Label $tickText ($tx-5) 505 14 $muted
    }
    Label 'Six-function gate total' $x 342 16 $ink $true
    for ($b = 0; $b -lt 3; $b++) {
        $build = $builds[$b]
        $value = & $p.get $build.key
        $width = $barMax * $value / $p.max
        $barY = 368 + $b * 36
        $barColor = Brush $build.color
        $g.FillRectangle($barColor, [float]$x, [float]$barY, [float][Math]::Max(3,$width), 21)
        $text = if ($p.unit -eq 's') { '{0:0.000} s' -f $value } elseif ($p.unit -eq 'KiB') { '{0:0} KB' -f $value } else { '{0:0.0} MiB' -f $value }
        Label $text ($x+$width+7) ($barY-2) 15 $barColor $true
    }
}

$legendX = 55
foreach ($build in $builds) {
    $g.FillRectangle((Brush $build.color), $legendX, 566, 18, 18)
    Label $build.label ($legendX+27) 563 17 $ink
    $legendX += 425
}
$g.DrawLine($grid, 55, 600, 1545, 600)
Label 'Median of five measured runs per build and function after one warmup. Windows Job Objects account for child-process CPU and peak committed memory.' 55 617 15 $muted
Label 'Selection: Rust 2 functions, C++ 4 functions. Ultra dispatches the chosen native implementation per function.' 55 640 15 $muted
$canvas.Save($pngPath, [Drawing.Imaging.ImageFormat]::Png)
$g.Dispose()
$canvas.Dispose()
Write-Output $pngPath
