; ModuleID = '1.cpp'
source_filename = "1.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%struct.C = type { %struct.A }
%struct.A = type { void (i8*, i8*)* }

@c = dso_local global %struct.C { %struct.A { void (i8*, i8*)* @_Z13copy_no_checkPcS_ } }, align 8
@p1 = external dso_local global i8*, align 8
@p2 = external dso_local global i8*, align 8

declare dso_local void @_Z13copy_no_checkPcS_(i8*, i8*) #0

; Function Attrs: mustprogress noinline norecurse optnone uwtable
define dso_local i32 @main() #1 {
  br label %1

1:                                                ; preds = %0
  %2 = load void (i8*, i8*)*, void (i8*, i8*)** getelementptr inbounds (%struct.C, %struct.C* @c, i32 0, i32 0, i32 0), align 8
  %3 = load i8*, i8** @p1, align 8
  %4 = load i8*, i8** @p2, align 8
  call void %2(i8* %3, i8* %4)
  ret i32 0
}

attributes #0 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { mustprogress noinline norecurse optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!0, !1, !2}
!llvm.ident = !{!3}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 7, !"uwtable", i32 1}
!2 = !{i32 7, !"frame-pointer", i32 2}
!3 = !{!"clang version 13.0.0 (https://github.com/llvm/llvm-project/ 24c8eaec9467b2aaf70b0db33a4e4dd415139a50)"}
