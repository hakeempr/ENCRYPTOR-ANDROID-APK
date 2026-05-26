// MainActivity.java
package com.example.aes256encrypt;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.*;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import java.io.*;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.InflaterOutputStream;

public class MainActivity extends AppCompatActivity {

    // --- UI references ---
    private TextView    tvSelectedFile;
    private EditText    etPassword;
    private Button      btnPickFile, btnEncrypt, btnDecrypt, btnTogglePass;
    private ProgressBar progressBar;
    private TextView    tvStatus;

    // --- State ---
    private Uri  selectedFileUri  = null;
    private boolean passwordVisible = false;

    // --- Threading ---
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler         uiHandler = new Handler(Looper.getMainLooper());

    // --- Magic header written at the start of every encrypted file ---
    private static final byte[] MAGIC = {0x37, 0x41, 0x45, 0x4E, 0x43}; // "7AENC"

    // -------------------------------------------------------------------------
    // File picker launchers (SAF — no raw path permissions needed)
    // -------------------------------------------------------------------------

    /** Opens any file for encryption */
    private final ActivityResultLauncher<Intent> pickFileLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == Activity.RESULT_OK && result.getData() != null) {
                    selectedFileUri = result.getData().getData();
                    String name = getFileName(selectedFileUri);
                    tvSelectedFile.setText(name != null ? name : selectedFileUri.toString());
                    setStatus("File selected: " + name, false);
                }
            });

    /** Creates the output .enc file for encryption */
    private Uri pendingEncryptOutputUri = null;
    private final ActivityResultLauncher<Intent> createEncFileLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == Activity.RESULT_OK && result.getData() != null) {
                    pendingEncryptOutputUri = result.getData().getData();
                    char[] password = etPassword.getText().toString().toCharArray();
                    runEncrypt(selectedFileUri, pendingEncryptOutputUri, password);
                }
            });

    /** Creates the output decrypted file */
    private Uri pendingDecryptOutputUri = null;
    private String pendingDecryptOutputName = null;
    private final ActivityResultLauncher<Intent> createDecFileLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() == Activity.RESULT_OK && result.getData() != null) {
                    pendingDecryptOutputUri = result.getData().getData();
                    char[] password = etPassword.getText().toString().toCharArray();
                    runDecrypt(selectedFileUri, pendingDecryptOutputUri, password);
                }
            });

    // -------------------------------------------------------------------------
    // Lifecycle
    // -------------------------------------------------------------------------

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUiProgrammatically();   // No XML layout — everything built in code
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    // -------------------------------------------------------------------------
    // UI — built entirely in Java (no activity_main.xml required)
    // -------------------------------------------------------------------------

    private void buildUiProgrammatically() {
        // Root scroll view so the UI works on small screens
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(24), dp(32), dp(24), dp(32));

        // ── Title ──────────────────────────────────────────────────────────────
        TextView title = new TextView(this);
        title.setText("AES-256 File Encryptor");
        title.setTextSize(22);
        title.setTextColor(getColor(android.R.color.black));
        root.addView(title, matchWidth());

        TextView subtitle = new TextView(this);
        subtitle.setText("7-Zip compatible AES-256 + PBKDF2");
        subtitle.setTextSize(14);
        subtitle.setTextColor(getColor(android.R.color.darker_gray));
        subtitle.setPadding(0, dp(4), 0, dp(24));
        root.addView(subtitle, matchWidth());

        // ── File picker section ────────────────────────────────────────────────
        addLabel(root, "Input file");

        LinearLayout fileRow = new LinearLayout(this);
        fileRow.setOrientation(LinearLayout.HORIZONTAL);
        fileRow.setGravity(android.view.Gravity.CENTER_VERTICAL);

        tvSelectedFile = new TextView(this);
        tvSelectedFile.setHint("No file selected");
        tvSelectedFile.setTextSize(14);
        tvSelectedFile.setSingleLine(true);
        tvSelectedFile.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        tvSelectedFile.setBackgroundResource(android.R.drawable.edit_text);
        tvSelectedFile.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams tvParams = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tvParams.setMarginEnd(dp(8));
        fileRow.addView(tvSelectedFile, tvParams);

        btnPickFile = new Button(this);
        btnPickFile.setText("Browse");
        btnPickFile.setOnClickListener(v -> openFilePicker());
        fileRow.addView(btnPickFile, wrapContent());

        root.addView(fileRow, matchWidth());

        // ── Password section ───────────────────────────────────────────────────
        addLabel(root, "Password");

        LinearLayout passRow = new LinearLayout(this);
        passRow.setOrientation(LinearLayout.HORIZONTAL);
        passRow.setGravity(android.view.Gravity.CENTER_VERTICAL);

        etPassword = new EditText(this);
        etPassword.setHint("Enter password");
        etPassword.setInputType(InputType.TYPE_CLASS_TEXT |
                InputType.TYPE_TEXT_VARIATION_PASSWORD);
        etPassword.setTextSize(15);
        LinearLayout.LayoutParams epParams = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        epParams.setMarginEnd(dp(8));
        passRow.addView(etPassword, epParams);

        btnTogglePass = new Button(this);
        btnTogglePass.setText("Show");
        btnTogglePass.setOnClickListener(v -> togglePasswordVisibility());
        passRow.addView(btnTogglePass, wrapContent());

        root.addView(passRow, matchWidth());

        // ── Action buttons ─────────────────────────────────────────────────────
        addVerticalSpace(root, 24);

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setWeightSum(2);

        btnEncrypt = new Button(this);
        btnEncrypt.setText("🔒  Encrypt");
        btnEncrypt.setOnClickListener(v -> onEncryptClicked());
        LinearLayout.LayoutParams encParams = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        encParams.setMarginEnd(dp(8));
        actionRow.addView(btnEncrypt, encParams);

        btnDecrypt = new Button(this);
        btnDecrypt.setText("🔓  Decrypt");
        btnDecrypt.setOnClickListener(v -> onDecryptClicked());
        actionRow.addView(btnDecrypt, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        root.addView(actionRow, matchWidth());

        // ── Progress bar ───────────────────────────────────────────────────────
        addVerticalSpace(root, 20);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setIndeterminate(true);
        progressBar.setVisibility(View.GONE);
        root.addView(progressBar, matchWidth());

        // ── Status text ────────────────────────────────────────────────────────
        addVerticalSpace(root, 8);

        tvStatus = new TextView(this);
        tvStatus.setTextSize(14);
        tvStatus.setTextColor(getColor(android.R.color.darker_gray));
        tvStatus.setText("Select a file and enter a password to begin.");
        root.addView(tvStatus, matchWidth());

        scroll.addView(root);
        setContentView(scroll);
    }

    // -------------------------------------------------------------------------
    // Button handlers
    // -------------------------------------------------------------------------

    private void openFilePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        pickFileLauncher.launch(intent);
    }

    private void togglePasswordVisibility() {
        passwordVisible = !passwordVisible;
        if (passwordVisible) {
            etPassword.setInputType(InputType.TYPE_CLASS_TEXT |
                    InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
            btnTogglePass.setText("Hide");
        } else {
            etPassword.setInputType(InputType.TYPE_CLASS_TEXT |
                    InputType.TYPE_TEXT_VARIATION_PASSWORD);
            btnTogglePass.setText("Show");
        }
        etPassword.setSelection(etPassword.getText().length());
    }

    private void onEncryptClicked() {
        if (!validateInputs()) return;

        String originalName = getFileName(selectedFileUri);
        String outputName   = (originalName != null ? originalName : "file") + ".enc";

        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, outputName);
        createEncFileLauncher.launch(intent);
    }

    private void onDecryptClicked() {
        if (!validateInputs()) return;

        String encName   = getFileName(selectedFileUri);
        // Strip .enc suffix for the suggested output name
        String outputName = (encName != null && encName.endsWith(".enc"))
                ? encName.substring(0, encName.length() - 4)
                : (encName != null ? encName + ".dec" : "decrypted_file");

        pendingDecryptOutputName = outputName;

        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, outputName);
        createDecFileLauncher.launch(intent);
    }

    // -------------------------------------------------------------------------
    // Encrypt / Decrypt — run on background thread
    // -------------------------------------------------------------------------

    private void runEncrypt(Uri inputUri, Uri outputUri, char[] password) {
        setProcessingState(true, "Encrypting…");

        executor.execute(() -> {
            try {
                // 1. Read input
                byte[] raw = readUri(inputUri);

                // 2. Compress
                byte[] compressed = compress(raw);

                // 3. Encrypt
                byte[] encrypted = CryptoEngine.encrypt(compressed, password);

                // 4. Write with magic header
                try (OutputStream out = getContentResolver().openOutputStream(outputUri)) {
                    if (out == null) throw new IOException("Cannot open output stream");
                    out.write(MAGIC);
                    out.write(encrypted);
                }

                // 5. Clear password from memory
                Arrays.fill(password, '\0');

                uiHandler.post(() -> {
                    setProcessingState(false, null);
                    setStatus("✅ Encrypted successfully → " + getFileName(outputUri), false);
                });

            } catch (Exception e) {
                Arrays.fill(password, '\0');
                uiHandler.post(() -> {
                    setProcessingState(false, null);
                    setStatus("❌ Encryption failed: " + e.getMessage(), true);
                });
            }
        });
    }

    private void runDecrypt(Uri inputUri, Uri outputUri, char[] password) {
        setProcessingState(true, "Decrypting…");

        executor.execute(() -> {
            try {
                // 1. Read encrypted file
                byte[] raw = readUri(inputUri);

                // 2. Validate magic header
                if (!hasMagicHeader(raw)) {
                    throw new IllegalArgumentException(
                            "Not a valid .enc file (missing header)");
                }

                // 3. Strip header and decrypt
                byte[] payload    = Arrays.copyOfRange(raw, MAGIC.length, raw.length);
                byte[] compressed = CryptoEngine.decrypt(payload, password);

                // 4. Decompress
                byte[] plaintext = decompress(compressed);

                // 5. Write output
                try (OutputStream out = getContentResolver().openOutputStream(outputUri)) {
                    if (out == null) throw new IOException("Cannot open output stream");
                    out.write(plaintext);
                }

                Arrays.fill(password, '\0');

                uiHandler.post(() -> {
                    setProcessingState(false, null);
                    setStatus("✅ Decrypted successfully → " + getFileName(outputUri), false);
                });

            } catch (Exception e) {
                Arrays.fill(password, '\0');
                uiHandler.post(() -> {
                    setProcessingState(false, null);
                    String msg = e.getMessage();
                    // BadPaddingException usually means wrong password
                    if (msg != null && msg.toLowerCase().contains("pad")) {
                        msg = "Wrong password or corrupted file.";
                    }
                    setStatus("❌ Decryption failed: " + msg, true);
                });
            }
        });
    }

    // -------------------------------------------------------------------------
    // Compression helpers
    // -------------------------------------------------------------------------

    private byte[] compress(byte[] data) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (DeflaterOutputStream def = new DeflaterOutputStream(bos)) {
            def.write(data);
        }
        return bos.toByteArray();
    }

    private byte[] decompress(byte[] data) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (InflaterOutputStream inf = new InflaterOutputStream(bos)) {
            inf.write(data);
        }
        return bos.toByteArray();
    }

    // -------------------------------------------------------------------------
    // Utility helpers
    // -------------------------------------------------------------------------

    private byte[] readUri(Uri uri) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IOException("Cannot open: " + uri);
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int n;
            while ((n = in.read(chunk)) != -1) buffer.write(chunk, 0, n);
            return buffer.toByteArray();
        }
    }

    private boolean hasMagicHeader(byte[] data) {
        if (data.length < MAGIC.length) return false;
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) return false;
        }
        return true;
    }

    private String getFileName(Uri uri) {
        if (uri == null) return null;
        String result = null;
        if ("content".equals(uri.getScheme())) {
            try (android.database.Cursor cursor = getContentResolver().query(
                    uri, null, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int idx = cursor.getColumnIndex(
                            android.provider.OpenableColumns.DISPLAY_NAME);
                    if (idx >= 0) result = cursor.getString(idx);
                }
            }
        }
        if (result == null) {
            result = uri.getLastPathSegment();
        }
        return result;
    }

    private boolean validateInputs() {
        if (selectedFileUri == null) {
            setStatus("⚠️ Please select a file first.", true);
            return false;
        }
        if (etPassword.getText().toString().isEmpty()) {
            setStatus("⚠️ Please enter a password.", true);
            return false;
        }
        if (etPassword.getText().length() < 8) {
            setStatus("⚠️ Password must be at least 8 characters.", true);
            return false;
        }
        return true;
    }

    private void setProcessingState(boolean processing, String statusMsg) {
        btnEncrypt.setEnabled(!processing);
        btnDecrypt.setEnabled(!processing);
        btnPickFile.setEnabled(!processing);
        progressBar.setVisibility(processing ? View.VISIBLE : View.GONE);
        if (statusMsg != null) setStatus(statusMsg, false);
    }

    private void setStatus(String message, boolean isError) {
        tvStatus.setText(message);
        tvStatus.setTextColor(getColor(isError
                ? android.R.color.holo_red_dark
                : android.R.color.darker_gray));
    }

    // -------------------------------------------------------------------------
    // Layout helpers
    // -------------------------------------------------------------------------

    private void addLabel(LinearLayout parent, String text) {
        TextView lbl = new TextView(this);
        lbl.setText(text);
        lbl.setTextSize(13);
        lbl.setTextColor(getColor(android.R.color.darker_gray));
        lbl.setPadding(0, dp(16), 0, dp(4));
        parent.addView(lbl, matchWidth());
    }

    private void addVerticalSpace(LinearLayout parent, int dpVal) {
        View space = new View(this);
        parent.addView(space, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(dpVal)));
    }

    private LinearLayout.LayoutParams matchWidth() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams wrapContent() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}