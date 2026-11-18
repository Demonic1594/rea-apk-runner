.class Lcom/axjava/OverlayInputWindow$1;
.super Landroid/app/Dialog;
.source "OverlayInputWindow.java"


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/axjava/OverlayInputWindow;->apply()V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic val$owner:Landroid/app/Activity;


# direct methods
.method constructor <init>(Landroid/content/Context;Landroid/app/Activity;)V
    .locals 0

    .line 77
    iput-object p2, p0, Lcom/axjava/OverlayInputWindow$1;->val$owner:Landroid/app/Activity;

    invoke-direct {p0, p1}, Landroid/app/Dialog;-><init>(Landroid/content/Context;)V

    return-void
.end method

.method private position(Landroid/view/MotionEvent;)V
    .locals 4

    .line 79
    const/4 v0, 0x2

    new-array v0, v0, [I

    .line 80
    iget-object v1, p0, Lcom/axjava/OverlayInputWindow$1;->val$owner:Landroid/app/Activity;

    invoke-virtual {v1}, Landroid/app/Activity;->getWindow()Landroid/view/Window;

    move-result-object v1

    invoke-virtual {v1}, Landroid/view/Window;->getDecorView()Landroid/view/View;

    move-result-object v1

    invoke-virtual {v1, v0}, Landroid/view/View;->getLocationOnScreen([I)V

    .line 81
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "M "

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {p1}, Landroid/view/MotionEvent;->getRawX()F

    move-result v2

    const/4 v3, 0x0

    aget v3, v0, v3

    int-to-float v3, v3

    sub-float/2addr v2, v3

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(F)Ljava/lang/StringBuilder;

    move-result-object v1

    const-string v2, " "

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {p1}, Landroid/view/MotionEvent;->getRawY()F

    move-result p1

    const/4 v2, 0x1

    aget v0, v0, v2

    int-to-float v0, v0

    sub-float/2addr p1, v0

    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(F)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    .line 82
    return-void
.end method


# virtual methods
.method public dispatchGenericMotionEvent(Landroid/view/MotionEvent;)Z
    .locals 2

    .line 93
    invoke-direct {p0, p1}, Lcom/axjava/OverlayInputWindow$1;->position(Landroid/view/MotionEvent;)V

    .line 94
    invoke-virtual {p1}, Landroid/view/MotionEvent;->getActionMasked()I

    move-result v0

    const/16 v1, 0x8

    if-ne v0, v1, :cond_0

    .line 95
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v1, "W "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const/16 v1, 0x9

    invoke-virtual {p1, v1}, Landroid/view/MotionEvent;->getAxisValue(I)F

    move-result p1

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(F)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    .line 96
    :cond_0
    const/4 p1, 0x1

    return p1
.end method

.method public dispatchKeyEvent(Landroid/view/KeyEvent;)Z
    .locals 4

    .line 99
    invoke-virtual {p1}, Landroid/view/KeyEvent;->getAction()I

    move-result v0

    const/4 v1, 0x1

    if-nez v0, :cond_0

    move v0, v1

    goto :goto_0

    :cond_0
    const/4 v0, 0x0

    .line 100
    :goto_0
    nop

    .line 101
    invoke-virtual {p1}, Landroid/view/KeyEvent;->getKeyCode()I

    move-result v2

    sparse-switch v2, :sswitch_data_0

    const/4 v2, 0x0

    goto :goto_1

    .line 109
    :sswitch_0
    const-string v2, "End"

    goto :goto_1

    .line 108
    :sswitch_1
    const-string v2, "Home"

    goto :goto_1

    .line 105
    :sswitch_2
    const-string v2, "Delete"

    goto :goto_1

    .line 104
    :sswitch_3
    const-string v2, "Backspace"

    goto :goto_1

    .line 102
    :sswitch_4
    const-string v2, "Return"

    goto :goto_1

    .line 107
    :sswitch_5
    const-string v2, "Right"

    goto :goto_1

    .line 106
    :sswitch_6
    const-string v2, "Left"

    goto :goto_1

    .line 103
    :sswitch_7
    const-string v2, "Escape"

    .line 111
    :goto_1
    if-eqz v2, :cond_1

    new-instance p1, Ljava/lang/StringBuilder;

    invoke-direct {p1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v3, "K "

    invoke-virtual {p1, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    const-string v2, " "

    invoke-virtual {p1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1, v0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    return v1

    .line 112
    :cond_1
    invoke-virtual {p1}, Landroid/view/KeyEvent;->getUnicodeChar()I

    move-result v2

    .line 113
    if-eqz v0, :cond_2

    const/16 v0, 0x20

    if-lt v2, v0, :cond_2

    const/16 v0, 0x7e

    if-gt v2, v0, :cond_2

    new-instance p1, Ljava/lang/StringBuilder;

    invoke-direct {p1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "C "

    invoke-virtual {p1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1, v2}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    return v1

    .line 115
    :cond_2
    invoke-super {p0, p1}, Landroid/app/Dialog;->dispatchKeyEvent(Landroid/view/KeyEvent;)Z

    move-result p1

    return p1

    :sswitch_data_0
    .sparse-switch
        0x4 -> :sswitch_7
        0x15 -> :sswitch_6
        0x16 -> :sswitch_5
        0x42 -> :sswitch_4
        0x43 -> :sswitch_3
        0x6f -> :sswitch_7
        0x70 -> :sswitch_2
        0x7a -> :sswitch_1
        0x7b -> :sswitch_0
        0xa0 -> :sswitch_4
    .end sparse-switch
.end method

.method public dispatchTouchEvent(Landroid/view/MotionEvent;)Z
    .locals 0

    .line 84
    invoke-direct {p0, p1}, Lcom/axjava/OverlayInputWindow$1;->position(Landroid/view/MotionEvent;)V

    .line 85
    invoke-virtual {p1}, Landroid/view/MotionEvent;->getActionMasked()I

    move-result p1

    packed-switch p1, :pswitch_data_0

    :pswitch_0
    goto :goto_0

    .line 88
    :pswitch_1
    const-string p1, "B 0"

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    goto :goto_0

    .line 86
    :pswitch_2
    const-string p1, "B 1"

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    .line 90
    :goto_0
    const/4 p1, 0x1

    return p1

    :pswitch_data_0
    .packed-switch 0x0
        :pswitch_2
        :pswitch_1
        :pswitch_0
        :pswitch_1
    .end packed-switch
.end method

.method public onWindowFocusChanged(Z)V
    .locals 0

    .line 118
    invoke-super {p0, p1}, Landroid/app/Dialog;->onWindowFocusChanged(Z)V

    .line 119
    if-nez p1, :cond_0

    const-string p1, "F 0"

    invoke-static {p1}, Lcom/axjava/OverlayInputWindow;->access$000(Ljava/lang/String;)V

    .line 120
    :cond_0
    return-void
.end method
