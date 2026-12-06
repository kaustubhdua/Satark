package com.satark.mobile

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Bundled VT323 (SIL OFL) keeps the pixel look consistent with the web app. */
private val ArcadeFont = FontFamily(Font(R.font.vt323))

private val Ink = Color(0xFF080A10)
private val Panel = Color(0xFF11151F)
private val PanelRaised = Color(0xFF171D29)
private val Mint = Color(0xFF8CF5D4)
private val Violet = Color(0xFF9A82FF)
private val Amber = Color(0xFFFFCA78)
private val Rose = Color(0xFFFF718B)
private val TextPrimary = Color(0xFFF4F7FC)
private val TextMuted = Color(0xFF9AA7B8)
private val Hairline = Color(0xFF293344)

@Composable
fun SatarkFileGuardScreen(
    statusText: String,
    datasetStatusText: String,
    resultsText: String,
    datasetSourceText: String,
    onDatasetSourceChange: (String) -> Unit,
    cancelVisible: Boolean,
    cancelEnabled: Boolean,
    onChooseFiles: () -> Unit,
    onCancelScan: () -> Unit,
    onChooseFolder: () -> Unit,
    onScanFolder: () -> Unit,
    onFrequentScan: () -> Unit,
    onDailyScan: () -> Unit,
    onStopScans: () -> Unit,
    onImportSnapshot: () -> Unit,
    onDatasetCoverage: () -> Unit,
    onClearDataset: () -> Unit,
    onRestoreSnapshot: () -> Unit,
    onHistorySearch: () -> Unit,
    onExportLatest: () -> Unit,
    onVerifyChain: () -> Unit,
    onClearHistory: () -> Unit,
    onRemoveFolderAccess: () -> Unit,
) {
    val scroll = rememberScrollState()
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF0B0E16), Ink, Color(0xFF0B1018))
                )
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .verticalScroll(scroll)
                .padding(horizontal = 20.dp, vertical = 18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Header()
            StatusPanel(statusText = statusText)
            SectionPanel(
                eyebrow = "01 / QUICK ACTION",
                title = "Scan a file",
                description = "Inspect files you deliberately share or select. The analysis stays on this device.",
                accent = Mint
            ) {
                PrimaryAction("Choose files to scan", "OPEN SYSTEM PICKER", onChooseFiles)
                AnimatedVisibility(visible = cancelVisible) {
                    SecondaryAction(
                        "Cancel after current file",
                        enabled = cancelEnabled,
                        accent = Rose,
                        onClick = onCancelScan
                    )
                }
            }
            SectionPanel(
                eyebrow = "02 / FOLDER WATCH",
                title = "Folder protection",
                description = "Monitor only a folder you explicitly grant. Android schedules rescans on a best-effort basis.",
                accent = Violet
            ) {
                PrimaryAction("Choose a folder to monitor", "GRANT FOLDER ACCESS", onChooseFolder)
                SecondaryAction("Scan selected folder now", onClick = onScanFolder)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Box(Modifier.weight(1f)) {
                        SecondaryAction("Every 15 min", accent = Violet, onClick = onFrequentScan)
                    }
                    Box(Modifier.weight(1f)) {
                        SecondaryAction("Daily scan", accent = Violet, onClick = onDailyScan)
                    }
                }
                SecondaryAction("Stop background scans", accent = Rose, onClick = onStopScans)
            }
            SectionPanel(
                eyebrow = "03 / LOCAL INTELLIGENCE",
                title = "Historical snapshot",
                description = "Import a fixed, provenance-labelled dataset. SATARK does not refresh threat data during a scan.",
                accent = Amber
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color(0xFF0B1018))
                        .border(1.dp, Hairline, RoundedCornerShape(14.dp))
                        .padding(horizontal = 14.dp, vertical = 12.dp)
                ) {
                    Text(
                        "DATASET SOURCE ID",
                        color = TextMuted,
                        fontSize = 10.sp,
                        fontFamily = ArcadeFont,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.1.sp
                    )
                    Spacer(Modifier.height(8.dp))
                    BasicTextField(
                        value = datasetSourceText,
                        onValueChange = onDatasetSourceChange,
                        singleLine = true,
                        textStyle = TextStyle(
                            color = TextPrimary,
                            fontSize = 14.sp,
                            fontFamily = ArcadeFont
                        ),
                        cursorBrush = SolidColor(Mint),
                        modifier = Modifier.fillMaxWidth(),
                        decorationBox = { inner ->
                            if (datasetSourceText.isEmpty()) {
                                Text("Enter snapshot identifier", color = TextMuted, fontSize = 14.sp)
                            }
                            inner()
                        }
                    )
                }
                StatusLine(datasetStatusText, Amber)
                PrimaryAction("Import snapshot CSV + manifests", "VERIFY & IMPORT", onImportSnapshot)
                SecondaryAction("View dataset coverage", onClick = onDatasetCoverage)
                SecondaryAction("Restore bundled EMBER2024 APK starter", accent = Amber, onClick = onRestoreSnapshot)
                SecondaryAction("Clear local threat dataset", accent = Rose, onClick = onClearDataset)
            }
            SectionPanel(
                eyebrow = "04 / FORENSIC RECORD",
                title = "Scan history",
                description = "Review local scan records, export the latest evidence report and verify the retained audit chain.",
                accent = Violet
            ) {
                PrimaryAction("Search and filter scan history", "SEARCH RECORDS", onHistorySearch)
                SecondaryAction("Export latest evidence report", onClick = onExportLatest)
                SecondaryAction("Verify local evidence chain", accent = Mint, onClick = onVerifyChain)
                SecondaryAction("Clear local scan history", accent = Rose, onClick = onClearHistory)
            }
            SectionPanel(
                eyebrow = "05 / PRIVACY BOUNDARY",
                title = "Local by design",
                description = "SATARK reads file bytes to calculate SHA-256 and inspect bounded signatures. It does not extract document text, read chats, OCR images, preview, unpack or execute files. Private WhatsApp and Telegram storage remains inaccessible.",
                accent = Mint
            ) {
                NoticePill("NO INTERNET PERMISSION · NO CLOUD SCAN", Mint)
                Text(
                    "WorkManager is not continuous 24/7 protection. A no-match result is not proof that a file is safe.",
                    color = Amber,
                    fontSize = 12.sp,
                    lineHeight = 18.sp
                )
                SecondaryAction("Remove folder access and stop scheduled scans", accent = Rose, onClick = onRemoveFolderAccess)
            }
            SectionPanel(
                eyebrow = "LIVE OUTPUT",
                title = "Latest scan results",
                description = "Results and evidence reports are stored locally.",
                accent = Mint
            ) {
                Crossfade(targetState = resultsText, label = "scan-results") { value ->
                    Text(
                        value,
                        color = TextPrimary,
                        fontSize = 12.sp,
                        lineHeight = 19.sp,
                        fontFamily = ArcadeFont
                    )
                }
            }
            Footer()
        }
    }
}

@Composable
private fun Header() {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(Mint)
                    .padding(horizontal = 9.dp, vertical = 7.dp)
            ) {
                Text("S", color = Ink, fontWeight = FontWeight.Black, fontSize = 16.sp)
            }
            Column {
                Text(
                    "SATARK  /  FIELD SYSTEMS",
                    color = Mint,
                    fontSize = 10.sp,
                    fontFamily = ArcadeFont,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.4.sp
                )
                Text("File Guard", color = TextMuted, fontSize = 10.sp, letterSpacing = 1.8.sp)
            }
            Spacer(Modifier.weight(1f))
            NoticePill("OFFLINE", Mint)
        }
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                "Your files.\nYour perimeter.",
                color = TextPrimary,
                fontSize = 34.sp,
                lineHeight = 38.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = (-1.2).sp
            )
            Text(
                "PRIVATE FILE INSPECTION  /  ON-DEVICE ENGINE",
                color = TextMuted,
                fontSize = 12.sp,
                fontFamily = ArcadeFont,
                letterSpacing = 1.0.sp
            )
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(3.dp)
                .clip(CircleShape)
                .background(Brush.horizontalGradient(listOf(Mint, Violet, Color.Transparent)))
        )
    }
}

@Composable
private fun StatusPanel(statusText: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(Brush.linearGradient(listOf(Color(0xFF172A2A), Color(0xFF17172A))))
            .border(1.dp, Color(0xFF34504D), RoundedCornerShape(18.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            NoticePill("LOCAL ENGINE", Mint)
            Spacer(Modifier.weight(1f))
            Text("SYS / 01", color = TextMuted, fontSize = 12.sp, fontFamily = ArcadeFont)
        }
        Text(
            "Your files are checked here.",
            color = TextPrimary,
            fontSize = 19.sp,
            fontWeight = FontWeight.Bold
        )
        Text(
            "No cloud scan, no account and no remote hash lookup. Share an attachment to SATARK or choose it below.",
            color = TextMuted,
            fontSize = 12.sp,
            lineHeight = 18.sp
        )
        Crossfade(targetState = statusText, label = "scan-status") { value ->
            Text(
                value,
                color = if (value.contains("FAILED") || value.contains("UNAVAILABLE")) Rose else Mint,
                fontSize = 10.sp,
                fontFamily = ArcadeFont,
                fontWeight = FontWeight.Bold,
                lineHeight = 16.sp
            )
        }
    }
}

@Composable
private fun SectionPanel(
    eyebrow: String,
    title: String,
    description: String,
    accent: Color,
    content: @Composable () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Panel)
            .border(
                1.dp,
                Brush.linearGradient(listOf(accent.copy(alpha = 0.42f), Hairline, Hairline)),
                RoundedCornerShape(20.dp)
            )
            .animateContentSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(
            eyebrow,
            color = accent,
            fontSize = 12.sp,
            fontFamily = ArcadeFont,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.1.sp
        )
        Text(
            title,
            color = TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )
        Text(
            description,
            color = TextMuted,
            fontSize = 12.sp,
            lineHeight = 18.sp
        )
        content()
    }
}

@Composable
private fun PrimaryAction(title: String, detail: String, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(Brush.horizontalGradient(listOf(Mint, Color(0xFFB7FFE8))))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 15.dp, vertical = 13.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Text(title, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.ExtraBold)
        Text(
            detail,
            color = Color(0xFF31564B),
            fontSize = 12.sp,
            fontFamily = ArcadeFont,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.8.sp
        )
    }
}

@Composable
private fun SecondaryAction(
    title: String,
    enabled: Boolean = true,
    accent: Color = Violet,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(13.dp))
            .background(PanelRaised.copy(alpha = if (enabled) 1f else 0.5f))
            .border(1.dp, Hairline, RoundedCornerShape(13.dp))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .width(3.dp)
                .height(18.dp)
                .clip(CircleShape)
                .background(accent.copy(alpha = if (enabled) 1f else 0.3f))
        )
        Spacer(Modifier.width(10.dp))
        Text(
            title,
            color = if (enabled) TextPrimary else TextMuted,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.weight(1f)
        )
        Text("›", color = accent, fontSize = 20.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun StatusLine(value: String, accent: Color) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(accent.copy(alpha = 0.08f))
            .padding(11.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.width(6.dp).height(6.dp).clip(CircleShape).background(accent))
        Spacer(Modifier.width(9.dp))
        Text(
            value,
            color = accent,
            fontSize = 10.sp,
            lineHeight = 15.sp,
            fontFamily = ArcadeFont,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
private fun NoticePill(label: String, accent: Color) {
    Box(
        modifier = Modifier
            .clip(CircleShape)
            .background(accent.copy(alpha = 0.11f))
            .border(1.dp, accent.copy(alpha = 0.3f), CircleShape)
            .padding(horizontal = 9.dp, vertical = 5.dp)
    ) {
        Text(
            label,
            color = accent,
            fontSize = 12.sp,
            fontFamily = ArcadeFont,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.6.sp
        )
    }
}

@Composable
private fun Footer() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text("SATARK / FILE GUARD", color = TextMuted, fontSize = 12.sp, fontFamily = ArcadeFont)
        Text("LOCAL FIRST  •  v0.1", color = Mint, fontSize = 12.sp, fontFamily = ArcadeFont)
    }
}
