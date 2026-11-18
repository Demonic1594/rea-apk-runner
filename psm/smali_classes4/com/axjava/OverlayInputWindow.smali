.class public final Lcom/axjava/OverlayInputWindow;
.super Ljava/lang/Object;
.source "OverlayInputWindow.java"


# static fields
.field private static final EVENTS:Ljava/util/ArrayDeque;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/util/ArrayDeque<",
            "Ljava/lang/String;",
            ">;"
        }
    .end annotation
.end field

.field private static final FOCUS:Landroid/view/ViewTreeObserver$OnWindowFocusChangeListener;

.field private static final UI:Landroid/os/Handler;

.field private static volatile activity:Ljava/lang/ref/WeakReference;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/lang/ref/WeakReference<",
            "Landroid/app/Activity;",
            ">;"
        }
    .end annotation
.end field

.field private static dialog:Landroid/app/Dialog;

.field private static volatile failed:Z

.field private static volatile gameFocus:I

.field private static observed:Landroid/view/View;

.field private static volatile wanted:Z


# direct methods
.method public static synthetic $r8$lambda$YVU4R66ycLn-jUj58ofFYzYRC7A()V
    .locals 0

    invoke-static {}, Lcom/axjava/OverlayInputWindow;->apply()V

    return-void
.end method

.method static constructor <clinit>()V
    .locals 2

    .line 22
    new-instance v0, Landroid/os/Handler;

    invoke-static {}, Landroid/os/Looper;->getMainLooper()Landroid/os/Looper;

    move-result-object v1

    invoke-direct {v0, v1}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V

    sput-object v0, Lcom/axjava/OverlayInputWindow;->UI:Landroid/os/Handler;

    .line 23
    new-instance v0, Ljava/util/ArrayDeque;

    invoke-direct {v0}, Ljava/util/ArrayDeque;-><init>()V

    sput-object v0, Lcom/axjava/OverlayInputWindow;->EVENTS:Ljava/util/ArrayDeque;

    .line 24
    new-instance v0, Ljava/lang/ref/WeakReference;

    const/4 v1, 0x0

    invoke-direct {v0, v1}, Ljava/lang/ref/WeakReference;-><init>(Ljava/lang/Object;)V

    sput-object v0, Lcom/axjava/OverlayInputWindow;->activity:Ljava/lang/ref/WeakReference;

    .line 25
    const/4 v0, -0x1

    sput v0, Lcom/axjava/OverlayInputWindow;->gameFocus:I

    .line 30
    new-instance v0, Lcom/axjava/OverlayInputWindow$$ExternalSyntheticLambda2;

    invoke-direct {v0}, Lcom/axjava/OverlayInputWindow$$ExternalSyntheticLambda2;-><init>()V

    sput-object v0, Lcom/axjava/OverlayInputWindow;->FOCUS:Landroid/view/ViewTreeObserver$OnWindowFocusChangeListener;

    return-void
.end method

.method public constructor <init>()V
    .locals 0

    .line 21
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method static synthetic access$000(Ljava/lang/String;)V
    .locals 0

    .line 21
    invoke-static {p0}, Lcom/axjava/OverlayInputWindow;->push(Ljava/lang/String;)V

    return-void
.end method

.method private static apply()V
    .locals 6

    .line 69
    sget-object v0, Lcom/axjava/OverlayInputWindow;->activity:Ljava/lang/ref/WeakReference;

    invoke-virtual {v0}, Ljava/lang/ref/WeakReference;->get()Ljava/lang/Object;

    move-result-object v0

    check-cast v0, Landroid/app/Activity;

    .line 70
    sget-boolean v1, Lcom/axjava/OverlayInputWindow;->wanted:Z

    if-eqz v1, :cond_2

    if-eqz v0, :cond_2

    invoke-virtual {v0}, Landroid/app/Activity;->isFinishing()Z

    move-result v1

    if-nez v1, :cond_2

    invoke-virtual {v0}, Landroid/app/Activity;->isDestroyed()Z

    move-result v1

    if-eqz v1, :cond_0

    goto :goto_1

    .line 75
    :cond_0
    sget-object v1, Lcom/axjava/OverlayInputWindow;->dialog:Landroid/app/Dialog;

    if-eqz v1, :cond_1

    return-void

    .line 77
    :cond_1
    const/4 v1, 0x1

    const/4 v2, 0x0

    :try_start_0
    new-instance v3, Lcom/axjava/OverlayInputWindow$1;

    invoke-direct {v3, v0, v0}, Lcom/axjava/OverlayInputWindow$1;-><init>(Landroid/content/Context;Landroid/app/Activity;)V

    .line 122
    invoke-virtual {v3, v1}, Landroid/app/Dialog;->requestWindowFeature(I)Z

    .line 123
    invoke-virtual {v3, v2}, Landroid/app/Dialog;->setCancelable(Z)V

    .line 124
    new-instance v4, Landroid/widget/FrameLayout;

    invoke-direct {v4, v0}, Landroid/widget/FrameLayout;-><init>(Landroid/content/Context;)V

    invoke-virtual {v3, v4}, Landroid/app/Dialog;->setContentView(Landroid/view/View;)V

    .line 125
    invoke-virtual {v3}, Landroid/app/Dialog;->getWindow()Landroid/view/Window;

    move-result-object v4

    .line 126
    new-instance v5, Landroid/graphics/drawable/ColorDrawable;

    invoke-direct {v5, v2}, Landroid/graphics/drawable/ColorDrawable;-><init>(I)V

    invoke-virtual {v4, v5}, Landroid/view/Window;->setBackgroundDrawable(Landroid/graphics/drawable/Drawable;)V

    .line 127
    const/16 v5, 0xa

    invoke-virtual {v4, v5}, Landroid/view/Window;->clearFlags(I)V

    .line 128
    const/4 v5, 0x3

    invoke-virtual {v4, v5}, Landroid/view/Window;->setSoftInputMode(I)V

    .line 129
    invoke-virtual {v4}, Landroid/view/Window;->getDecorView()Landroid/view/View;

    move-result-object v5

    invoke-virtual {v0}, Landroid/app/Activity;->getWindow()Landroid/view/Window;

    move-result-object v0

    invoke-virtual {v0}, Landroid/view/Window;->getDecorView()Landroid/view/View;

    move-result-object v0

    invoke-virtual {v0}, Landroid/view/View;->getSystemUiVisibility()I

    move-result v0

    invoke-virtual {v5, v0}, Landroid/view/View;->setSystemUiVisibility(I)V

    .line 130
    invoke-virtual {v3}, Landroid/app/Dialog;->show()V

    .line 131
    const/4 v0, -0x1

    invoke-virtual {v4, v0, v0}, Landroid/view/Window;->setLayout(II)V

    .line 132
    sput-object v3, Lcom/axjava/OverlayInputWindow;->dialog:Landroid/app/Dialog;
    :try_end_0
    .catch Ljava/lang/RuntimeException; {:try_start_0 .. :try_end_0} :catch_0

    .line 137
    goto :goto_0

    .line 133
    :catch_0
    move-exception v0

    .line 134
    sput-boolean v2, Lcom/axjava/OverlayInputWindow;->wanted:Z

    .line 135
    sput-boolean v1, Lcom/axjava/OverlayInputWindow;->failed:Z

    .line 136
    const-string v1, "ArceusOverlay"

    const-string v2, "Cannot show input window"

    invoke-static {v1, v2, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    .line 138
    :goto_0
    return-void

    .line 71
    :cond_2
    :goto_1
    sget-object v0, Lcom/axjava/OverlayInputWindow;->dialog:Landroid/app/Dialog;

    if-eqz v0, :cond_3

    invoke-virtual {v0}, Landroid/app/Dialog;->dismiss()V

    const/4 v0, 0x0

    sput-object v0, Lcom/axjava/OverlayInputWindow;->dialog:Landroid/app/Dialog;

    .line 72
    :cond_3
    const-string v0, "F 0"

    invoke-static {v0}, Lcom/axjava/OverlayInputWindow;->push(Ljava/lang/String;)V

    .line 73
    return-void
.end method

.method public static attach(Landroid/app/Activity;)V
    .locals 2

    .line 42
    if-eqz p0, :cond_1

    sget-object v0, Lcom/axjava/OverlayInputWindow;->activity:Ljava/lang/ref/WeakReference;

    invoke-virtual {v0}, Ljava/lang/ref/WeakReference;->get()Ljava/lang/Object;

    move-result-object v0

    if-ne v0, p0, :cond_0

    goto :goto_0

    .line 43
    :cond_0
    new-instance v0, Ljava/lang/ref/WeakReference;

    invoke-direct {v0, p0}, Ljava/lang/ref/WeakReference;-><init>(Ljava/lang/Object;)V

    sput-object v0, Lcom/axjava/OverlayInputWindow;->activity:Ljava/lang/ref/WeakReference;

    .line 44
    const/4 v0, -0x1

    sput v0, Lcom/axjava/OverlayInputWindow;->gameFocus:I

    .line 45
    const/4 v0, 0x0

    sput-boolean v0, Lcom/axjava/OverlayInputWindow;->failed:Z

    .line 46
    sget-object v0, Lcom/axjava/OverlayInputWindow;->UI:Landroid/os/Handler;

    new-instance v1, Lcom/axjava/OverlayInputWindow$$ExternalSyntheticLambda0;

    invoke-direct {v1, p0}, Lcom/axjava/OverlayInputWindow$$ExternalSyntheticLambda0;-><init>(Landroid/app/Activity;)V

    invoke-virtual {v0, v1}, Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z

    .line 56
    return-void

    .line 42
    :cond_1
    :goto_0
    return-void
.end method

.method public static gameFocus()I
    .locals 1

    .line 57
    sget v0, Lcom/axjava/OverlayInputWindow;->gameFocus:I

    return v0
.end method

.method static synthetic lambda$attach$1(Landroid/app/Activity;)V
    .locals 2

    .line 47
    sget-object v0, Lcom/axjava/OverlayInputWindow;->activity:Ljava/lang/ref/WeakReference;

    invoke-virtual {v0}, Ljava/lang/ref/WeakReference;->get()Ljava/lang/Object;

    move-result-object v0

    if-eq v0, p0, :cond_0

    return-void

    .line 48
    :cond_0
    sget-object v0, Lcom/axjava/OverlayInputWindow;->observed:Landroid/view/View;

    if-eqz v0, :cond_1

    invoke-virtual {v0}, Landroid/view/View;->getViewTreeObserver()Landroid/view/ViewTreeObserver;

    move-result-object v0

    invoke-virtual {v0}, Landroid/view/ViewTreeObserver;->isAlive()Z

    move-result v0

    if-eqz v0, :cond_1

    .line 49
    sget-object v0, Lcom/axjava/OverlayInputWindow;->observed:Landroid/view/View;

    invoke-virtual {v0}, Landroid/view/View;->getViewTreeObserver()Landroid/view/ViewTreeObserver;

    move-result-object v0

    sget-object v1, Lcom/axjava/OverlayInputWindow;->FOCUS:Landroid/view/ViewTreeObserver$OnWindowFocusChangeListener;

    invoke-virtual {v0, v1}, Landroid/view/ViewTreeObserver;->removeOnWindowFocusChangeListener(Landroid/view/ViewTreeObserver$OnWindowFocusChangeListener;)V

    .line 50
    :cond_1
    sget-object v0, Lcom/axjava/OverlayInputWindow;->dialog:Landroid/app/Dialog;

    if-eqz v0, :cond_2

    invoke-virtual {v0}, Landroid/app/Dialog;->dismiss()V

    const/4 v0, 0x0

    sput-object v0, Lcom/axjava/OverlayInputWindow;->dialog:Landroid/app/Dialog;

    .line 51
    :cond_2
    invoke-virtual {p0}, Landroid/app/Activity;->getWindow()Landroid/view/Window;

    move-result-object p0

    invoke-virtual {p0}, Landroid/view/Window;->getDecorView()Landroid/view/View;

    move-result-object p0

    sput-object p0, Lcom/axjava/OverlayInputWindow;->observed:Landroid/view/View;

    .line 52
    invoke-virtual {p0}, Landroid/view/View;->getViewTreeObserver()Landroid/view/ViewTreeObserver;

    move-result-object p0

    sget-object v0, Lcom/axjava/OverlayInputWindow;->FOCUS:Landroid/view/ViewTreeObserver$OnWindowFocusChangeListener;

    invoke-virtual {p0, v0}, Landroid/view/ViewTreeObserver;->addOnWindowFocusChangeListener(Landroid/view/ViewTreeObserver$OnWindowFocusChangeListener;)V

    .line 53
    sget-object p0, Lcom/axjava/OverlayInputWindow;->observed:Landroid/view/View;

    invoke-virtual {p0}, Landroid/view/View;->hasWindowFocus()Z

    move-result p0

    sput p0, Lcom/axjava/OverlayInputWindow;->gameFocus:I

    .line 54
    invoke-static {}, Lcom/axjava/OverlayInputWindow;->apply()V

    .line 55
    return-void
.end method

.method static synthetic lambda$static$0(Z)V
    .locals 0

    .line 30
    sput p0, Lcom/axjava/OverlayInputWindow;->gameFocus:I

    return-void
.end method

.method public static poll()Ljava/lang/String;
    .locals 2

    .line 39
    sget-object v0, Lcom/axjava/OverlayInputWindow;->EVENTS:Ljava/util/ArrayDeque;

    monitor-enter v0

    :try_start_0
    invoke-virtual {v0}, Ljava/util/ArrayDeque;->pollFirst()Ljava/lang/Object;

    move-result-object v1

    check-cast v1, Ljava/lang/String;

    monitor-exit v0

    return-object v1

    :catchall_0
    move-exception v1

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    throw v1
.end method

.method private static push(Ljava/lang/String;)V
    .locals 3

    .line 33
    sget-object v0, Lcom/axjava/OverlayInputWindow;->EVENTS:Ljava/util/ArrayDeque;

    monitor-enter v0

    .line 34
    :try_start_0
    invoke-virtual {v0}, Ljava/util/ArrayDeque;->size()I

    move-result v1

    const/16 v2, 0x200

    if-lt v1, v2, :cond_0

    invoke-virtual {v0}, Ljava/util/ArrayDeque;->clear()V

    const-string v1, "F 0"

    invoke-virtual {v0, v1}, Ljava/util/ArrayDeque;->add(Ljava/lang/Object;)Z

    .line 35
    :cond_0
    invoke-virtual {v0, p0}, Ljava/util/ArrayDeque;->add(Ljava/lang/Object;)Z

    .line 36
    monitor-exit v0

    .line 37
    return-void

    .line 36
    :catchall_0
    move-exception p0

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    throw p0
.end method

.method public static request(Z)Z
    .locals 3

    .line 59
    sget-object v0, Lcom/axjava/OverlayInputWindow;->activity:Ljava/lang/ref/WeakReference;

    invoke-virtual {v0}, Ljava/lang/ref/WeakReference;->get()Ljava/lang/Object;

    move-result-object v0

    check-cast v0, Landroid/app/Activity;

    .line 60
    const/4 v1, 0x0

    if-eqz v0, :cond_3

    invoke-virtual {v0}, Landroid/app/Activity;->isFinishing()Z

    move-result v2

    if-nez v2, :cond_3

    invoke-virtual {v0}, Landroid/app/Activity;->isDestroyed()Z

    move-result v0

    if-eqz v0, :cond_0

    goto :goto_0

    .line 61
    :cond_0
    if-eqz p0, :cond_1

    sget-boolean v0, Lcom/axjava/OverlayInputWindow;->failed:Z

    if-eqz v0, :cond_1

    return v1

    .line 62
    :cond_1
    sget-boolean v0, Lcom/axjava/OverlayInputWindow;->wanted:Z

    if-eq v0, p0, :cond_2

    .line 63
    sput-boolean p0, Lcom/axjava/OverlayInputWindow;->wanted:Z

    .line 64
    sget-object p0, Lcom/axjava/OverlayInputWindow;->UI:Landroid/os/Handler;

    new-instance v0, Lcom/axjava/OverlayInputWindow$$ExternalSyntheticLambda1;

    invoke-direct {v0}, Lcom/axjava/OverlayInputWindow$$ExternalSyntheticLambda1;-><init>()V

    invoke-virtual {p0, v0}, Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z

    .line 66
    :cond_2
    const/4 p0, 0x1

    return p0

    .line 60
    :cond_3
    :goto_0
    return v1
.end method
