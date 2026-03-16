#include "include/Taint.h"
#include "include/Common.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/BinaryFormat/Dwarf.h" 
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Constants.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Analysis/CallGraph.h"  
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Operator.h"
#include "llvm/Pass.h"
#include <llvm/IR/InlineAsm.h>

using namespace llvm;

bool TaintPass::doInitialization(Module *M){
    errs() << "=== Starting Improved Cross-Function Error Handling Analysis ===\n";
    if (!Ctx->Callees.empty() || !Ctx->Callers.empty()) {
        errs() << "Using pre-built indirect call graph:\n";
        errs() << "  Total indirect call sites: " << Ctx->Callees.size() << "\n";
        
        int totalTargets = 0;
        for (auto &Entry : Ctx->Callees) {
            totalTargets += Entry.second.size();
        }
        errs() << "  Total potential targets: " << totalTargets << "\n";
    } else {
        errs() << "WARNING: No indirect call graph found!\n";
    }

    RWAnalyzer.run(M);

    if (CurrentMode == MODE_UAF) {
        DerefAnalyzer.run(M);
    }
    NRAnalyzer.run(M);

    bool Changed = true;
    while (Changed) {
        Changed = false;
        for (auto &F : *M) {
            if (Ctx->ErrorReturnFuncs.count(&F)) continue;
            if (InterproceduralErrorAnalysis(&F)) {
                Changed = true;
            }
        }
    }

    PropagateErrorTaintOnCFG(M);
    errs() << "=== Cross-Function Error Handling Analysis Complete ===\n";
    return false;
}

void TaintPass::IdentifyAllFreePoints(Module *M){
    errs() << "Identifying all free points in error handling CFG...\n";
    AllFreePoints.clear();

    if (ErrorHandlingBlocks.empty()) {
        for (Function &F : *M) {
            IdentifyErrorHandlingPaths(&F);
        }
    }
    for (BasicBlock *BB : ErrorHandlingBlocks) {

        std::vector<FreePointInfo> NodeFreePoints;
        FindDirectFreePoints(BB, NodeFreePoints);
        FindReleaseWrapperFreePoints(BB, NodeFreePoints);
        FindExternalFreePoints(BB, NodeFreePoints);

        for (const FreePointInfo &FreePoint : NodeFreePoints) {
            AllFreePoints.push_back(FreePoint);
        }
    }

    errs() << "Total free points identified: " << AllFreePoints.size() << "\n";
}

//over
void TaintPass::FindExternalFreePoints(BasicBlock *BB, std::vector<FreePointInfo> &FreePoints) {
    static std::set<StringRef> MemFreeAPIs = {
        "kfree", "vfree", "free", "kmem_cache_free", "kzfree",
        "dma_free_coherent", "kvfree"
    };
    
    std::set<Function*> Visited;
    
    for (auto &I : *BB) {
        if (CallInst *CI = dyn_cast<CallInst>(&I)) {
            Function *Callee = CI->getCalledFunction();
            
            if (Callee && !Callee->isDeclaration() && Visited.insert(Callee).second) {
                for (auto &CalleeBB : *Callee) {
                    for (auto &CalleeI : CalleeBB) {
                        if (CallInst *CalleeCI = dyn_cast<CallInst>(&CalleeI)) {
                            Function *CalleeCallee = CalleeCI->getCalledFunction();
                            if (CalleeCallee) {
                                StringRef Name = CalleeCallee->getName();
                                
                                if (MemFreeAPIs.count(Name) && CalleeCI->arg_size() > 0) {
                                    Value *FreedArg = CalleeCI->getArgOperand(0);
                                    Value *MappedArg = nullptr;
                                    if (Argument *Arg = dyn_cast<Argument>(FreedArg)) {
                                        if (Arg->getParent() == Callee) {
                                            int ArgNo = Arg->getArgNo();
                                            if (ArgNo < (int)CI->arg_size()) {
                                                MappedArg = CI->getArgOperand(ArgNo);
                                            }
                                        }
                                    }
                                    if (MappedArg) {
                                        FreePointInfo FreePoint(CI, MappedArg, BB->getParent(), BB, CI, "external_free");
                                        FreePoints.push_back(FreePoint);
                                    }
                                }
                                
                                if (RWAnalyzer.Result.isReleaseWrapper(CalleeCallee)) {
                                    std::string WrapperName = Name.str();
                                    auto it = RWAnalyzer.Result.GlobalReleaseTransitMap.find(WrapperName);
                                    if (it != RWAnalyzer.Result.GlobalReleaseTransitMap.end()) {
                                        for (auto &entry : it->second) {
                                            int wrapperArgIdx = entry.first;
                                            if (wrapperArgIdx >= (int)CalleeCI->arg_size()) continue;
                                            Value *PassedArg = CalleeCI->getArgOperand(wrapperArgIdx);
                                            if (Argument *Arg = dyn_cast<Argument>(PassedArg)) {
                                                if (Arg->getParent() == Callee) {
                                                    int CalleeArgNo = Arg->getArgNo();
                                                    if (CalleeArgNo < (int)CI->arg_size()) {
                                                        Value *CallerArg = CI->getArgOperand(CalleeArgNo);
                                                        for (ReleaseSummary *RS : entry.second) {
                                                            std::string type = "external_wrapper[" + RS->getFieldAccessString() + "]";
                                                            FreePointInfo FreePoint(CI, CallerArg, BB->getParent(), BB, CI, type);
                                                            FreePoint.FieldPath = RS->getFieldPath();
                                                            FreePoints.push_back(FreePoint);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}


//over
void TaintPass::FindReleaseWrapperFreePoints(BasicBlock *BB, 
                                             std::vector<FreePointInfo> &FreePoints){
    for (auto &I : *BB) {
        if (CallInst *CI = dyn_cast<CallInst>(&I)) {
            std::vector<Function*> Callees;
            if (Function *DirectCallee = CI->getCalledFunction()) {
                Callees.push_back(DirectCallee);
            } else {
                auto It = Ctx->Callees.find(CI);
                if (It != Ctx->Callees.end()) {
                    for (Function *F : It->second) {
                        Callees.push_back(F);
                    }
                }
            }

            for (Function *Callee : Callees) {
                if (!Callee) continue;

                if (RWAnalyzer.Result.isReleaseWrapper(Callee)){
                    std::string CalleeName = Callee->getName().str();
                    auto funcIt = RWAnalyzer.Result.GlobalReleaseTransitMap.find(CalleeName);
                    if (funcIt != RWAnalyzer.Result.GlobalReleaseTransitMap.end()){
                        for (auto& argEntry : funcIt->second){
                            int argIdx = argEntry.first;
                            if (argIdx >= (int)CI->arg_size()) continue;
                            Value *BasePtr = CI->getArgOperand(argIdx);
                            for (ReleaseSummary* RS : argEntry.second){
                                std::string freeType = "field_aware_wrapper[" + 
                                    RS->getFieldAccessString() + "]";
                                FreePointInfo FreePoint(CI, BasePtr, BB->getParent(), BB, CI, freeType);
                                FreePoint.FieldPath = RS->getFieldPath();
                                FreePoints.push_back(FreePoint);
                                errs() << "  Found wrapper free (indirect/direct): " << CalleeName 
                                    << " in BB " << BB->getName() << "\n";
                            }
                        }
                    }
                }
            }

        }
    }
}

//over
void TaintPass::FindDirectFreePoints(BasicBlock *BB, std::vector<FreePointInfo> &FreePoints){
    static std::set<StringRef> MemFreeAPIs = {
        "kfree", "vfree", "free", "kmem_cache_free", "kzfree",
        "dma_free_coherent", "kvfree"
    };

    for (auto &I : *BB) {
        if (CallInst *CI = dyn_cast<CallInst>(&I)) {
            Function *Callee = CI->getCalledFunction();
            if (Callee) {
                StringRef CalleeName = Callee->getName();
                if (MemFreeAPIs.count(CalleeName) && CI->arg_size() > 0) {
                    Value *FreedPtr = CI->getArgOperand(0);
                    
                    FreePointInfo FreePoint(CI, FreedPtr, BB->getParent(), BB, CI, "direct_free");
                    FreePoints.push_back(FreePoint);
                    
                    errs() << "  Found direct free: " << CalleeName 
                           << " in BB " << BB->getName() << "\n";
                }
            }
        }
    }
}

//over
void TaintPass::IdentifyErrorHandlingPaths(Function *F){
    if (F->isDeclaration()) return;
    
    // Heuristic: If function name contains "release", "free", etc., consider all blocks
    if (F->getName().contains("release") || F->getName().contains("free") ||
        F->getName().contains("remove") || F->getName().contains("destruct") || 
        F->getName().contains("put") || F->getName().contains("exit")) {
        for (auto &BB : *F) {
            ErrorHandlingBlocks.insert(&BB);
        }
        return;
    }

    std::map<Value*, CallInst*> ErrorReturnSources;
    std::set<Value*> TaintedValues;
    std::set<Instruction*> ErrorValidations;
    std::set<BasicBlock*> DirectErrorBBs;

    for (auto &BB : *F) {
        for (auto &I : BB) {
            if (CallInst *CI = dyn_cast<CallInst>(&I)) {
                Function *Callee = CI->getCalledFunction();
                bool isErrorReturnCall = false;
                
                if (Callee && Ctx->ErrorReturnFuncs.count(Callee)) {
                    isErrorReturnCall = true;
                } else if (!Callee) {
                    auto Callees = Ctx->Callees.find(CI);
                    if (Callees != Ctx->Callees.end()) {
                        for (Function *PotentialCallee : Callees->second) {
                            if (Ctx->ErrorReturnFuncs.count(PotentialCallee)) {
                                isErrorReturnCall = true;
                                break;
                            }
                        }
                    }
                }

                if (isErrorReturnCall && !CI->getType()->isVoidTy()) {
                    ErrorReturnSources[CI] = CI;
                    TaintedValues.insert(CI);
                }

                if (CurrentMode == MODE_NPD){
                    bool isSource = false;
                    if (Callee) {
                        if (NRAnalyzer.Result.mayReturnNull(Callee)) isSource = true;
                    }
                    else {
                        if (Ctx->Callees.count(CI)) {
                            for (Function *T : Ctx->Callees[CI]) {
                                if (NRAnalyzer.Result.mayReturnNull(T)) {
                                    isSource = true;
                                    break;
                                }
                            }
                        }
                    }

                    if (isSource) {
                        TaintedValues.insert(CI);
                        ErrorReturnSources[CI] = CI;
                        ErrorHandlingBlocks.insert(&BB);
                        DirectErrorBBs.insert(&BB);
                    }
                }
            }

        }

    }

    if (F->getName().contains("__mlx5_ib_add")) {
        errs() << "DEBUG: IdentifyErrorHandlingPaths " << F->getName() << "\n";
        errs() << "  Sources: " << ErrorReturnSources.size() << "\n";
    }

    if (!ErrorReturnSources.empty()) {
        std::queue<Value*> WorkList;
        for (auto &Source : ErrorReturnSources) {
            WorkList.push(Source.first);
        }
    
        while (!WorkList.empty()) {
            Value *TaintedValue = WorkList.front();
            WorkList.pop();
            
            for (User *U : TaintedValue->users()) {
                if (Instruction *I = dyn_cast<Instruction>(U)) {
                    if (!I->getParent() || I->getParent()->getParent() != F) continue;
                    if (TaintedValues.count(I)) continue;
                    
                    bool NewTaint = false;
                    
                    if (LoadInst *LI = dyn_cast<LoadInst>(I)) {
                        if (LI->getPointerOperand() == TaintedValue) NewTaint = true;
                    } else if (StoreInst *SI = dyn_cast<StoreInst>(I)) {
                        if (SI->getValueOperand() == TaintedValue) {
                            Value *Ptr = SI->getPointerOperand();
                            if (!TaintedValues.count(Ptr)) {
                                TaintedValues.insert(Ptr);
                                WorkList.push(Ptr);
                            }
                        }
                    } else if (BitCastInst *BC = dyn_cast<BitCastInst>(I)) {
                        if (BC->getOperand(0) == TaintedValue) NewTaint = true;
                    } else if (PHINode *PN = dyn_cast<PHINode>(I)) {
                        for (Value *Inc : PN->incoming_values()) {
                            if (Inc == TaintedValue) {
                                NewTaint = true;
                                break;
                            }
                        }
                    } else if (ICmpInst *Cmp = dyn_cast<ICmpInst>(I)) {
                        if (Cmp->getOperand(0) == TaintedValue || Cmp->getOperand(1) == TaintedValue) {
                            ErrorValidations.insert(Cmp);
                            NewTaint = true;
                        }
                    } else if (CallInst *CI = dyn_cast<CallInst>(I)) {
                        Function *Callee = CI->getCalledFunction();
                        if (Callee) {
                            StringRef Name = Callee->getName();
                            if (Name.contains("IS_ERR") || Name.contains("PTR_ERR")) {
                                for (unsigned i = 0; i < CI->arg_size(); i++) {
                                    if (CI->getArgOperand(i) == TaintedValue) {
                                        ErrorValidations.insert(CI);
                                        NewTaint = true;
                                        break;
                                    }
                                }
                            }
                        }
                        for (unsigned i = 0; i < CI->arg_size(); i++) {
                            if (CI->getArgOperand(i) == TaintedValue) {
                                if (!CI->getType()->isVoidTy()) NewTaint = true;
                                break;
                            }
                        }
                    }
                    
                    if (NewTaint) {
                        TaintedValues.insert(I);
                        WorkList.push(I);
                    }
                }
            }
        }
    }
    
    for (Instruction *Validation : ErrorValidations){
        for (User *U : Validation->users()) {
            if (BranchInst *BI = dyn_cast<BranchInst>(U)) {
                if (BI->isConditional() && BI->getCondition() == Validation) {
                    BasicBlock *TrueBB = BI->getSuccessor(0);
                    BasicBlock *FalseBB = BI->getSuccessor(1);
                    
                    bool errorInTrueBranch = DetermineErrorBranch(Validation);
                    
                    if (errorInTrueBranch) {
                        DirectErrorBBs.insert(TrueBB);
                    } else {
                        DirectErrorBBs.insert(FalseBB);
                    }
                    DirectErrorBBs.insert(BI->getParent());
                }
            }
        }
    }

    //step 4
    std::set<BasicBlock*> SinkBlocks;
    for (auto &BB : *F){
        if (ReturnInst *RI = dyn_cast<ReturnInst>(BB.getTerminator())){
            Value *RetVal = RI->getReturnValue();
            if (RetVal){
                if (F->getName().contains("__mlx5_ib_add")) {
                     errs() << "DEBUG: ReturnInst in __mlx5_ib_add: " << *RI << "\n";
                     errs() << "       RetVal: " << *RetVal << " Type: " << *RetVal->getType() << "\n";
                }

                if (ConstantInt *CI = dyn_cast<ConstantInt>(RetVal)) {
                    if (CI->isNegative()) SinkBlocks.insert(&BB);
                } 
                else if (PHINode *PN = dyn_cast<PHINode>(RetVal)) {
                    for (unsigned i = 0; i < PN->getNumIncomingValues(); ++i) {
                        Value *IV = PN->getIncomingValue(i);
                        if (ConstantInt *CI = dyn_cast<ConstantInt>(IV)) {
                            if (CI->isNegative()) {
                                SinkBlocks.insert(PN->getIncomingBlock(i));
                            }
                        }
                    }
                } 
                else if (LoadInst *LI = dyn_cast<LoadInst>(RetVal)){
                    Value *Ptr = LI->getPointerOperand();
                    for (User *U : Ptr->users()){
                        for (User *U : Ptr->users()) {
                            if (StoreInst *SI = dyn_cast<StoreInst>(U)){
                                if (SI->getPointerOperand() == Ptr){
                                    Value *StoredVal = SI->getValueOperand();
                                    if (ConstantInt *CI = dyn_cast<ConstantInt>(StoredVal)) {
                                        if (CI->isNegative()) {
                                            SinkBlocks.insert(SI->getParent());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    std::set<BasicBlock*> BackReachable;
    std::vector<BasicBlock*> BackWorkList;
    for (BasicBlock *BB : SinkBlocks) {
        BackReachable.insert(BB);
        BackWorkList.push_back(BB);
    }

    while (!BackWorkList.empty()) {
        BasicBlock *CurrentBB = BackWorkList.back();
        BackWorkList.pop_back();
        
        for (BasicBlock *Pred : predecessors(CurrentBB)) {
            if (BackReachable.insert(Pred).second) {
                BackWorkList.push_back(Pred);
            }
        }
    }

    //step 6
    std::queue<BasicBlock*> BBWorkList;
    std::set<BasicBlock*> Visited;

    for (BasicBlock *DirectErrorBB : DirectErrorBBs) {
        bool satisfyConstraint = (CurrentMode == MODE_NPD) ? true : BackReachable.count(DirectErrorBB);
        if (satisfyConstraint) {
            BBWorkList.push(DirectErrorBB);
            Visited.insert(DirectErrorBB);
            ErrorHandlingBlocks.insert(DirectErrorBB);
        }
    }

    while (!BBWorkList.empty()) {
        BasicBlock *CurrentBB = BBWorkList.front();
        BBWorkList.pop();
        
        for (BasicBlock *Succ : successors(CurrentBB)) {
            if (Visited.count(Succ)) continue;
            
            // Only add if it can reach error return (Backward constraint)
            // For NPD, we explore forward freely (pruning happens during analysis)
            bool satisfyConstraint = (CurrentMode == MODE_NPD) ? true : BackReachable.count(Succ);
            
            if (satisfyConstraint) {
                BBWorkList.push(Succ);
                Visited.insert(Succ);
                ErrorHandlingBlocks.insert(Succ);
            }
        }
    }

    if (DirectErrorBBs.empty() && !BackReachable.empty()) {
        for (BasicBlock *BB : BackReachable) {
            ErrorHandlingBlocks.insert(BB);
        }
    }

    if (F->getName().contains("__mlx5_ib_add")) {
        errs() << "  DirectBBs: " << DirectErrorBBs.size() << "\n";
        errs() << "  SinkBlocks: " << SinkBlocks.size() << "\n";
        errs() << "  BackReachable: " << BackReachable.size() << "\n";
        errs() << "  ErrorBBs: " << ErrorHandlingBlocks.size() << "\n";
    }
}

//over
bool TaintPass::DetermineErrorBranch(Instruction *Validation) {
    if (ICmpInst *Cmp = dyn_cast<ICmpInst>(Validation)) {
        if (Cmp->getOperand(0)->getType()->isPointerTy() || 
            Cmp->getOperand(1)->getType()->isPointerTy()) {
            if (isa<ConstantPointerNull>(Cmp->getOperand(0)) || 
                isa<ConstantPointerNull>(Cmp->getOperand(1))) {
                return Cmp->getPredicate() == CmpInst::ICMP_EQ;
            }
        } else {
            if (Cmp->getPredicate() == CmpInst::ICMP_SLT) {
                if (ConstantInt *CI = dyn_cast<ConstantInt>(Cmp->getOperand(1))) {
                    if (CI->isZero()) return true;
                }
            } else if (Cmp->getPredicate() == CmpInst::ICMP_NE) {
                if (ConstantInt *CI = dyn_cast<ConstantInt>(Cmp->getOperand(1))) {
                    if (CI->isZero()) return true;
                }
            }
        }
    }
    return true;
}

//over
void TaintPass::IdentifyNPDSources(Module *M) {
    errs() << "Identifying NPD Sources (Functions returning NULL)...\n";
    AllFreePoints.clear();
    ErrorHandlingBlocks.clear();
    
    for (Function &F : *M) {
        if (F.isDeclaration()) continue;
        
        for (BasicBlock &BB : F) {
            ErrorHandlingBlocks.insert(&BB);
        }
        
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (CallInst *CI = dyn_cast<CallInst>(&I)) {
                    bool isSource = false;
                    Function *Callee = CI->getCalledFunction();
                    
                    if (Callee) {
                        if (NRAnalyzer.Result.mayReturnNull(Callee)) isSource = true;
                    } else {
                        if (Ctx->Callees.count(CI)) {
                            for (Function *T : Ctx->Callees[CI]) {
                                if (NRAnalyzer.Result.mayReturnNull(T)) {
                                    isSource = true;
                                    break;
                                }
                            }
                        }
                    }
                    
                    if (isSource) {
                        FreePointInfo FreePoint(CI, CI, &F, &BB, CI, "null_source");
                        AllFreePoints.push_back(FreePoint);
                    }
                }
            }
        }
    }
    errs() << "Total NPD sources identified: " << AllFreePoints.size() << "\n";
}

//over
void TaintPass::PropagateErrorTaintOnCFG(Module *M){
    errs() << "=== Starting Free-Point-Centric Error Taint Propagation ===\n";
    
    if (CurrentMode == MODE_UAF) {
        IdentifyAllFreePoints(M);
    } else {
        IdentifyNPDSources(M);
    }
    for (const FreePointInfo &FreePoint : AllFreePoints) {
        errs() << "Analyzing Free Point: " << FreePoint.FreeType 
               << " in function " << FreePoint.ContainingFunc->getName() << "\n";
        AnalyzeIndividualFreePoint(FreePoint);
    }

    PrintFreePointStatistics();
    errs() << "=== Free-Point-Centric Error Taint Propagation Complete ===\n";
}

void TaintPass::PrintFreePointStatistics() {
    std::map<std::string, int> freeTypeCounts;
    std::map<Function*, int> funcFreeCounts;
    
    for (const FreePointInfo &FP : AllFreePoints) {
        freeTypeCounts[FP.FreeType]++;
        funcFreeCounts[FP.ContainingFunc]++;
    }
    
    errs() << "\n=== Free Point Statistics ===\n";
    errs() << "Total Free Points: " << AllFreePoints.size() << "\n";
    
    errs() << "By Type:\n";
    for (auto &entry : freeTypeCounts) {
        errs() << "  " << entry.first << ": " << entry.second << "\n";
    }
    
    errs() << "Top Functions by Free Count:\n";
    std::vector<std::pair<Function*, int>> sortedFuncs(funcFreeCounts.begin(), funcFreeCounts.end());
    std::sort(sortedFuncs.begin(), sortedFuncs.end(), 
              [](const auto &a, const auto &b) { return a.second > b.second; });
    
    int count = 0;
    for (auto &entry : sortedFuncs) {
        if (count++ >= 10) break;
        errs() << "  " << entry.first->getName() << ": " << entry.second << "\n";
    }
    errs() << "==============================\n\n";
}


//over
void TaintPass::AnalyzeIndividualFreePoint(const FreePointInfo &FreePoint){
    CurrentFreePointUAFFound = false;
    CurrentFreePoint = &FreePoint;

    vector<int> fieldPath = ExtractFieldPathFromFreePoint(FreePoint);
    
    TaintState initialTaint;
    initialTaint.TaintedValue = FreePoint.FreedPointer;

    initialTaint.FieldPath = fieldPath;

    initialTaint.SourceInst = FreePoint.TriggerInst;
    initialTaint.TaintType = FreePoint.FreeType;
    initialTaint.PropagationDepth = 0;

    initialTaint.addPathNode(FreePoint.FreeCall, "Initial taint source");
    PropagateFromFreePointWithFieldSensitivity(FreePoint, initialTaint);
}

//over
void TaintPass::PropagateFromFreePointWithFieldSensitivity(
    const FreePointInfo &FreePoint,
    const TaintState &InitialTaint){

    std::queue<std::pair<Instruction*, TaintState>> WorkList;
    std::set<std::pair<Instruction*, TaintState>> Visited;

    Instruction *NextInst = FreePoint.TriggerInst->getNextNode();
    if (!NextInst){
        BasicBlock *BB = FreePoint.TriggerInst->getParent();
        for (BasicBlock *Succ : successors(BB)) {
            if (ErrorHandlingBlocks.count(Succ)) {
                WorkList.push({&Succ->front(), InitialTaint});
            }
        }
    }else{
        WorkList.push({NextInst, InitialTaint});
    }

    while (!WorkList.empty()){
        if (CurrentFreePointUAFFound) break;
        auto [CurrentInst, CurrentTaint] = WorkList.front();
        WorkList.pop();
        if (Visited.count({CurrentInst, CurrentTaint})) {
            continue;
        }
        Visited.insert({CurrentInst, CurrentTaint});
        
        if (CurrentTaint.PropagationDepth >= MAX_PROPAGATION_DEPTH) {
            continue;
        }
        BasicBlock *CurrentBB = CurrentInst->getParent();
        PropagateToSuccessorWithFieldSensitivity(CurrentInst, CurrentBB, CurrentTaint, WorkList);
    }
}



//over
void TaintPass::PropagateToSuccessorWithFieldSensitivity(
    Instruction *CurrentInst, 
    BasicBlock *CurrentBB,
    const TaintState &CurrentTaint,
    std::queue<std::pair<Instruction*, TaintState>> &WorkList){

    TaintState newTaint = CurrentTaint;
    AliasContext *aliasCtx = GetOrBuildFunctionAlias(CurrentBB->getParent());

    BasicBlock::iterator It(CurrentInst);
    BasicBlock::iterator E = CurrentBB->end();
    Instruction *EndInst = nullptr;
    CallInst *FoundCall = nullptr;
    ReturnInst *FoundRet = nullptr;

    for (; It != E; ++It) {
        if (CallInst *CI = dyn_cast<CallInst>(&*It)) {
            FoundCall = CI;
            EndInst = CI;
            break;
        }
        if (ReturnInst *RI = dyn_cast<ReturnInst>(&*It)) {
            FoundRet = RI;
            EndInst = RI;
            break;
        }
    }
    Instruction *ProcessEndInst = (EndInst) ? EndInst->getNextNode() : nullptr;
    BasicBlock::iterator EndIt = ProcessEndInst ? ProcessEndInst->getIterator() : CurrentBB->end();
    ProcessInstructionsInRange(CurrentInst, EndIt, newTaint, aliasCtx, *CurrentFreePoint);

    if (CurrentFreePointUAFFound) return;
    if (!newTaint.TaintedValue) return;

    if (FoundCall){
        if (FoundCall != newTaint.SourceInst){
            if (Function *F = FoundCall->getCalledFunction()) {
                 PropagateToCallee(FoundCall, F, newTaint, WorkList);
            }
             // Indirect Call
            if (Ctx->Callees.count(FoundCall)) {
                for (Function *F : Ctx->Callees[FoundCall]) {
                    PropagateToCallee(FoundCall, F, newTaint, WorkList);
                }
            }
        }

        Instruction *Next = FoundCall->getNextNode();
        if (Next) {
            TaintState nextState = newTaint;
            nextState.PropagationDepth++;
            WorkList.push({Next, nextState});
        }
        return;
    }
    if (FoundRet) {
        PropagateFromCallee(CurrentBB, newTaint, WorkList);
        return;
    }

    newTaint.PropagationDepth++;
    Instruction *Term = CurrentBB->getTerminator();
    if (Term){
        for (BasicBlock *Succ : successors(CurrentBB)){
            if (ErrorHandlingBlocks.count(Succ)){
                if (ShouldPrunePath(CurrentBB, Succ, newTaint)) continue;
                WorkList.push({&Succ->front(), newTaint});
            }
        }
    }
}

//over
void TaintPass::PropagateFromCallee(
    BasicBlock *CalleeExitBB,
    const TaintState &CurrentTaint,
    std::queue<std::pair<Instruction*, TaintState>> &WorkList){
    if (CurrentTaint.CallStack.empty()) return;
    CallInst *CallSite = CurrentTaint.CallStack.back();

    Function *Caller = CallSite->getFunction();
    Function *Callee = CalleeExitBB->getParent();
    errs() << "    Propagating taint back from callee " << Callee->getName() 
        << " to caller " << Caller->getName() << "\n";

    TaintState callerTaint = CurrentTaint;
    callerTaint.CallStack.pop_back();
    Instruction *NextInst = CallSite->getNextNode();
    if (!NextInst) return;

    if (ReturnInst *RI = dyn_cast<ReturnInst>(CalleeExitBB->getTerminator())){
        Value *RetVal = RI->getReturnValue();
        if (RetVal && CurrentTaint.TaintedValue == RetVal){
            callerTaint.TaintedValue = CallSite;
            callerTaint.addPathNode(CallSite, "Returned from Callee");
            WorkList.push({NextInst, callerTaint});
            return;
        }
    }

    if (Argument *Arg = dyn_cast<Argument>(CurrentTaint.TaintedValue)){
        if (Arg->getParent() == Callee) {
            int ArgNo = Arg->getArgNo();
            if (ArgNo < (int)CallSite->arg_size()) {
                Value *CallerOp = CallSite->getArgOperand(ArgNo);
                callerTaint.TaintedValue = CallerOp;
                callerTaint.addPathNode(CallSite, "Returned via argument");
                WorkList.push({NextInst, callerTaint});
            }
        }
    }
}


//over
void TaintPass::PropagateToCallee(
    CallInst *CallSite,
    Function *Callee,
    const TaintState &CurrentTaint,
    std::queue<std::pair<Instruction*, TaintState>> &WorkList){

    if (!CallSite || !Callee || Callee->isDeclaration()) return;

    Function *Caller = CallSite->getFunction();
    AliasContext *callerCtx = GetOrBuildFunctionAlias(Caller);
    errs() << "    Propagating taint to callee " << Callee->getName() << "\n";
    for (unsigned i = 0; i < CallSite->arg_size() && i < Callee->arg_size(); i++){
        Value *ActualArg = CallSite->getArgOperand(i);
        Value *actualBase = getBasePointer(ActualArg);
        Value *taintBase = getBasePointer(CurrentTaint.TaintedValue);
        if (IsAliased(actualBase, taintBase, callerCtx)){
            Argument *FormalArg = Callee->getArg(i);
            std::vector<int> argFieldPath = extractFieldPathFromValue(ActualArg);
            std::vector<int> taintBasePath = extractFieldPathFromValue(CurrentTaint.TaintedValue);
            std::vector<int> relativePath = ComputeRelativeFieldPath(
                taintBasePath, argFieldPath, CurrentTaint.FieldPath
            );

            TaintState calleeTaint = CurrentTaint;
            calleeTaint.TaintedValue = FormalArg;
            calleeTaint.FieldPath = relativePath;
            calleeTaint.PropagationDepth = CurrentTaint.PropagationDepth + 1;
            calleeTaint.addPathNode(CallSite, "Passed as argument " + std::to_string(i) + " to Callee");
            calleeTaint.CallStack.push_back(CallSite);

            BasicBlock &EntryBB = Callee->getEntryBlock();
            if (ErrorHandlingBlocks.count(&EntryBB)) {
                WorkList.push({&EntryBB.front(), calleeTaint});
                errs() << "      Mapped to formal argument " << i << "\n";
            }
        }
    }

}

//over
bool TaintPass::ShouldPrunePath(BasicBlock *From, BasicBlock *To, const TaintState &Taint){
    if (CurrentMode != MODE_NPD) return false;
    Instruction *Term = From->getTerminator();

    if (BranchInst *BI = dyn_cast<BranchInst>(Term)){

        if (BI->isConditional()) {
            if (From->getParent()->getName().contains("huge_pte_alloc")) {
                 StringRef FromName = From->hasName() ? From->getName() : "(unnamed)";
                 StringRef ToName = To->hasName() ? To->getName() : "(unnamed)";
                 errs() << "DEBUG: ShouldPrunePath " << FromName << " -> " << ToName << "\n";
                 errs() << "  Taint: " << *Taint.TaintedValue << "\n";
                 if (ICmpInst *Cmp = dyn_cast<ICmpInst>(BI->getCondition())) {
                     errs() << "  Cond: " << *Cmp << "\n";
                 } else {
                     errs() << "  Cond is NOT ICmp: " << *BI->getCondition() << "\n";
                 }
            }
            
            
            if (ICmpInst *Cmp = dyn_cast<ICmpInst>(BI->getCondition())){
                Value *Op0 = Cmp->getOperand(0);
                Value *Op1 = Cmp->getOperand(1);
                Value *Base0 = Op0;
                if (PtrToIntInst *PI = dyn_cast<PtrToIntInst>(Op0)) Base0 = PI->getOperand(0);
                Value *Base1 = Op1;
                if (PtrToIntInst *PI = dyn_cast<PtrToIntInst>(Op1)) Base1 = PI->getOperand(0);
                
                AliasContext *ctx = GetOrBuildFunctionAlias(From->getParent());
                bool op0Taint = IsAliased(Base0, Taint.TaintedValue, ctx);
                bool op1Taint = IsAliased(Base1, Taint.TaintedValue, ctx);
                
                bool op0Null = isa<ConstantPointerNull>(Op0) || (isa<ConstantInt>(Op0) && cast<ConstantInt>(Op0)->isZero());
                bool op1Null = isa<ConstantPointerNull>(Op1) || (isa<ConstantInt>(Op1) && cast<ConstantInt>(Op1)->isZero());
                if (From->getParent()->getName().contains("huge_pte_alloc")) {
                    errs() << "  Op0Taint: " << op0Taint << " Op1Null: " << op1Null << "\n";
                    errs() << "  Op1Taint: " << op1Taint << " Op0Null: " << op0Null << "\n";
                }

                if ((op0Taint && op1Null) || (op1Taint && op0Null)) {
                    if (Cmp->getPredicate() == CmpInst::ICMP_EQ) {
                        // if (ptr == NULL) -> False branch is Safe (ptr != NULL)
                        // Prune False branch
                        if (To == BI->getSuccessor(1)) return true;
                    } 
                    else if (Cmp->getPredicate() == CmpInst::ICMP_NE) {
                        // if (ptr != NULL) -> True branch is Safe
                        // Prune True branch
                        if (To == BI->getSuccessor(0)) return true;
                    }
                }
            
            }
        }
    }
    return false;
}

//over
Instruction* TaintPass::ProcessInstructionsInRange(
    Instruction *Start, 
    BasicBlock::iterator EndIt,
    TaintState &Taint, 
    AliasContext *aliasCtx, 
    const FreePointInfo &FreePoint){

    if (!Start) return nullptr;
    BasicBlock *BB = Start->getParent();
        BasicBlock::iterator It(Start);
    for (; It != EndIt; ++It) {
        Instruction &I = *It;
        if (CurrentFreePointUAFFound) break;
        //load
        if (LoadInst *LI = dyn_cast<LoadInst>(&I)){
            Value *LoadPtr = LI->getPointerOperand();

            if (CurrentMode == MODE_NPD){
                CheckNPD(LI, LoadPtr, Taint, aliasCtx);
            }else{
                if (Taint.NullPtrs.count(LoadPtr)) continue;

                if (!isa<AllocaInst>(getBasePointer(LoadPtr))){
                    if (IsFieldAccessMatching(LoadPtr, Taint, aliasCtx)){
                        ReportUAFForFreePoint("load", LI, Taint);
                    }
                }
            }

            if(Taint.TaintedMem.count(LoadPtr)){
                Taint.TaintedValue = LI;
                Taint.FieldPath.clear();
                Taint.addPathNode(LI, "Reloaded tainted value");
            }
            else{
                Value *PtrBase = getBasePointer(LoadPtr);
                Value *TaintBase = getBasePointer(Taint.TaintedValue);

                if (IsAliased(PtrBase, TaintBase, aliasCtx)){

                    std::vector<int> ptrPath = extractFieldPathFromValue(LoadPtr);
                    std::vector<int> taintPath = extractFieldPathFromValue(Taint.TaintedValue);
                    taintPath.insert(taintPath.end(), Taint.FieldPath.begin(), Taint.FieldPath.end());
                    bool isPrefix = true;

                    if (ptrPath.size() > taintPath.size()) isPrefix = false;
                    else{
                        for (size_t k = 0; k < ptrPath.size(); ++k) {
                            if (ptrPath[k] != taintPath[k]) { isPrefix = false; break; }
                        }
                    }

                    if (isPrefix && ptrPath.size() < taintPath.size() && taintPath[ptrPath.size()] == -1){
                        Taint.TaintedValue = LI;
                        std::vector<int> newPath;
                        for(size_t k = ptrPath.size() + 1; k < taintPath.size(); ++k) newPath.push_back(taintPath[k]);
                        Taint.FieldPath = newPath;
                        Taint.addPathNode(LI, "Loaded tainted value");

                    }
                }
            }



        }
        else if(StoreInst *SI = dyn_cast<StoreInst>(&I)){
            Value *StoredVal = SI->getValueOperand();
            Value *StorePtr = SI->getPointerOperand();

            if(CurrentMode == MODE_NPD){
                CheckNPD(SI, StorePtr, Taint, aliasCtx);
                if (Taint.TaintedValue && 
                    (IsAliased(StorePtr, Taint.TaintedValue, aliasCtx) || 
                    PointsTo(StorePtr, Taint.TaintedValue, aliasCtx))){
                    bool isTaintedStore = IsAliased(StoredVal, Taint.TaintedValue, aliasCtx);

                    if (!isTaintedStore && 
                         !isa<ConstantPointerNull>(StoredVal) && 
                         !(isa<ConstantInt>(StoredVal) && cast<ConstantInt>(StoredVal)->isZero())) {
                         
                         Taint.TaintedValue = nullptr; // Cleared
                         return nullptr; 
                     }
                }
            }
            else{
                if (isa<ConstantPointerNull>(StoredVal)) {
                    Taint.NullPtrs.insert(StorePtr);
                } else {
                    Taint.NullPtrs.erase(StorePtr);
                }


                if (IsStoreToFreedMemory(SI, Taint, aliasCtx)) {
                    ReportUAFForFreePoint("store", SI, Taint);
                }
            }

            if (IsAliased(StoredVal, Taint.TaintedValue, aliasCtx)){
                vector<int> ptrPath = extractFieldPathFromValue(StorePtr);
                ptrPath.push_back(-1);
                ptrPath.insert(ptrPath.end(), Taint.FieldPath.begin(), Taint.FieldPath.end());

                Taint.FieldPath = ptrPath;
                Taint.TaintedValue = StorePtr;
                Taint.TaintedMem.insert(StorePtr);
                Taint.addPathNode(SI, "Stored taint to memory");

            }
        }
    
        else if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(&I)){
            Value *Base = GEP->getPointerOperand();
            if (Base == Taint.TaintedValue){
                if (GEPOperator *GEPO = dyn_cast<GEPOperator>(GEP)){
                    int idx;
                    if (getGEPLayerIndex(GEPO, idx)){
                        if (Taint.FieldPath.size() < 10){
                            Taint.FieldPath.push_back(idx);
                            Taint.TaintedValue = GEP;
                            Taint.addPathNode(GEP, "Field index update");
                        }
                    }
                }
            }
        }
    
        else if (BitCastInst *BC = dyn_cast<BitCastInst>(&I)){
            if (IsAliased(BC->getOperand(0), Taint.TaintedValue, aliasCtx)) {
                Taint.TaintedValue = BC;
                Taint.addPathNode(BC, "Cast");
            }
        }

        else if (PHINode *PHI = dyn_cast<PHINode>(&I)) {
            for (unsigned i = 0; i < PHI->getNumIncomingValues(); i++) {
                if (IsAliased(PHI->getIncomingValue(i), Taint.TaintedValue, aliasCtx)) {
                    Taint.TaintedValue = PHI;
                    Taint.addPathNode(PHI, "Phi merge");
                    break;
                }
            }
        }

        else if (CallInst *CI = dyn_cast<CallInst>(&I)) {
             if (CurrentMode == MODE_UAF) {
                 CheckCallInstWithDerefSummary(CI, Taint, aliasCtx);
             }
        }
    }
    return nullptr;
}

//over
void TaintPass::CheckCallInstWithDerefSummary(
    CallInst *CI, 
    const TaintState &Taint,
    AliasContext *aliasCtx){



    if (!CI) return;
    Function *DirectCallee = CI->getCalledFunction();
    auto CheckDoubleFree = [&](Function *F){

        if (!F) return;
        StringRef CalleeName = F->getName();
        
        static std::set<StringRef> MemFreeAPIs = {
            "kfree", "vfree", "free", "kmem_cache_free", 
            "kzfree", "dma_free_coherent", "kvfree"
        };
        
        // 1. Direct Double Free
        if (MemFreeAPIs.count(CalleeName) && CI->arg_size() > 0) {
            Value *FreedPtr = CI->getArgOperand(0);
            if (IsFieldAccessMatching(FreedPtr, Taint, aliasCtx)) {
                ReportUAFForFreePoint("double-free", CI, Taint);
            }
        }
        if (RWAnalyzer.Result.isReleaseWrapper(F)) {

            if (F->getName().contains("mlx5r_umr_resource_cleanup")) {
                errs() << "DEBUG: Checking Wrapper mlx5r_umr_resource_cleanup in " << CI->getFunction()->getName() << "\n";
                if (Taint.TaintedValue) errs() << "  Taint: " << *Taint.TaintedValue << "\n";
                else errs() << "  Taint is NULL\n";
            }

            std::string CName = CalleeName.str();
            auto it = RWAnalyzer.Result.GlobalReleaseTransitMap.find(CName);
            if (it != RWAnalyzer.Result.GlobalReleaseTransitMap.end()){
                for (auto &entry : it->second){
                    int argIdx = entry.first;
                    if (argIdx >= (int)CI->arg_size()) continue;
                    Value *Arg = CI->getArgOperand(argIdx);
                    if (!Arg->getType()->isPointerTy()) continue;
                    if (CI->getFunction()->getName().contains("__mlx5_ib_add")){

                        bool alias = IsAliased(getBasePointer(Arg), getBasePointer(Taint.TaintedValue), aliasCtx);
                        if (!alias) {
                             errs() << "DEBUG: IsAliased FAILED in CheckDoubleFree\n";
                             errs() << "  ArgBase: " << *getBasePointer(Arg) << "\n";
                             errs() << "  TaintBase: " << *getBasePointer(Taint.TaintedValue) << "\n";
                         } else {
                             errs() << "DEBUG: IsAliased PASSED\n";
                         }
                    }
                    if (!IsAliased(getBasePointer(Arg), getBasePointer(Taint.TaintedValue), aliasCtx))
                        continue;
                    vector<int> argPath = extractFieldPathFromValue(Arg);
                    for (ReleaseSummary *RS : entry.second) {
                        vector<int> wrapperPath = RS->getFieldPath();
                        vector<int> fullFreedPath = argPath;
                        fullFreedPath.insert(fullFreedPath.end(), wrapperPath.begin(), wrapperPath.end());
                        if (fieldPathsOverlap(fullFreedPath, Taint.FieldPath)) {
                            ReportUAFForFreePoint("double-free-wrapper", CI, Taint);
                            return; 
                        }
                    }

                }
            }
        }
    };
    
    if (DirectCallee){
        CheckDoubleFree(DirectCallee);
        if (!DirectCallee->isDeclaration()) {
            CheckCallWithCallee(CI, DirectCallee, Taint, aliasCtx);
        }
    }

    if (!DirectCallee || DirectCallee->isDeclaration()) {
        auto CalleeIt = Ctx->Callees.find(CI);
        if (CalleeIt != Ctx->Callees.end()) {
            for (Function *PotentialCallee : CalleeIt->second) {
                CheckDoubleFree(PotentialCallee); // Check indirect target
                if (PotentialCallee && !PotentialCallee->isDeclaration()) {
                    CheckCallWithCallee(CI, PotentialCallee, Taint, aliasCtx);
                }
            }
        } else {
             if (CI->getFunction()->getName().contains("__mlx5_ib_add")) {
                 errs() << "DEBUG: No targets in Ctx->Callees for call: " << *CI << "\n";
             }
        }
    }

    if (!DirectCallee && (!Ctx || !Ctx->Callees.count(CI))) {
        for (unsigned i = 0; i < CI->arg_size(); i++) {
            Value *Arg = CI->getArgOperand(i);
            if (Arg->getType()->isPointerTy()) {
                if (IsFieldAccessMatching(Arg, Taint, aliasCtx)) {
                    ReportUAFForFreePoint("call_unknown", CI, Taint);
                    break;
                }
            }
        }
    }
}

//over
void TaintPass::CheckCallWithCallee(
    CallInst *CI,
    Function *Callee,
    const TaintState &Taint,
    AliasContext *aliasCtx){
    if (!CI || !Callee) return;
    for (unsigned i = 0; i < CI->arg_size() && i < Callee->arg_size(); i++){
        Value *Arg = CI->getArgOperand(i);
        if (!Arg->getType()->isPointerTy()) continue;

        if (!IsFieldAccessMatching(Arg, Taint, aliasCtx)) {
            continue;
        }

        std::vector<DereferenceSummary*> derefPaths = 
            DerefAnalyzer.Result.getDerefPaths(Callee, i);
        
        std::vector<int> argPath = extractFieldPathFromValue(Arg);
        std::vector<int> taintPath = extractFieldPathFromValue(Taint.TaintedValue);


        std::vector<int> relativePath = ComputeRelativeFieldPath(taintPath, argPath, {});
        
        if (derefPaths.empty()) {
            StringRef CalleeName = Callee->getName();
            if (IsDangerousFunction(CalleeName)) {
                // 危险函数，保守报告
                errs() << "    [DerefCheck] Dangerous function " << CalleeName 
                       << " with no summary, conservative report\n";
                ReportUAFForFreePoint("call_dangerous_no_summary", CI, Taint);
            }
            continue;
        }

        for (DereferenceSummary *DS : derefPaths){

            std::vector<int> fullDerefPath = MergeFieldPaths(relativePath, DS->FieldAccessPath);
            if (Taint.FieldPath.empty()) {
                // 整个对象被释放，任何解引用都是 UAF
                std::string useType = "call_deref_" + DS->DerefType;
                if (DS->IsWrite) useType += "_write";
                
                errs() << "      -> UAF detected (entire object freed)\n";
                ReportUAFForFreePoint(useType, CI, Taint);
                return;  // 只报告一次
            }

            if (fieldPathsOverlap(fullDerefPath, Taint.FieldPath)) {
                std::string useType = "call_deref_" + DS->DerefType;
                if (DS->IsWrite) useType += "_write";
                
                errs() << "      -> UAF detected (field path overlap)\n";
                ReportUAFForFreePoint(useType, CI, Taint);
                return;  // 只报告一次
            }
        }
    }
}

//over
bool TaintPass::IsDangerousFunction(StringRef FuncName) {
    static std::set<StringRef> DangerousFuncs = {
        "memcpy", "strcpy", "strlen", "sprintf", "printf", "fprintf",
        "memset", "memmove", "strcat", "strcmp", "strncmp", "sscanf"
    };
    
    for (StringRef Dangerous : DangerousFuncs) {
        if (FuncName.contains(Dangerous)) {
            return true;
        }
    }
    return false;
}

//over
std::vector<int> TaintPass::ComputeRelativeFieldPath(
    const std::vector<int> &basePath,
    const std::vector<int> &fullPath,
    const std::vector<int> &taintPath) {
    
    // 如果 fullPath 是 basePath 的扩展
    if (fullPath.size() >= basePath.size()) {
        bool isExtension = true;
        for (size_t i = 0; i < basePath.size(); i++) {
            if (basePath[i] != fullPath[i]) {
                isExtension = false;
                break;
            }
        }
        
        if (isExtension) {
            // 提取额外的路径部分
            std::vector<int> extra(fullPath.begin() + basePath.size(), fullPath.end());
            // 合并到taint路径
            return MergeFieldPaths(extra, taintPath);
        }
    }
    
    // 默认返回原路径
    return taintPath;
}

//over
std::vector<int> TaintPass::MergeFieldPaths(const std::vector<int> &prefix, 
                                            const std::vector<int> &suffix) {
    std::vector<int> result = prefix;
    result.insert(result.end(), suffix.begin(), suffix.end());
    
    // 规范化路径：移除连续的 -1（解引用）
    std::vector<int> normalized;
    for (size_t i = 0; i < result.size(); ++i) {
        if (result[i] == -1 && i + 1 < result.size() && result[i + 1] == -1) {
            continue; // 跳过冗余的解引用
        }
        normalized.push_back(result[i]);
    }
    
    return normalized;
}


//over
bool TaintPass::PointsTo(Value *Ptr, Value *Val, AliasContext *ctx){
    
    if (!Ptr || !Val || !ctx) return false;
    AliasNode *NPtr = getNode(Ptr, ctx);
    AliasNode *NVal = getNode(Val, ctx);
    if (!NPtr || !NVal) return false;
    
    if (ctx->ToNodeMap.count(NPtr)) {
        auto &Edges = ctx->ToNodeMap[NPtr];
        if (Edges.count(-1)) {
            AliasNode *Target = Edges[-1];
            return Target == NVal;
        }
    }
    return false;
}

//over
bool TaintPass::IsStoreToFreedMemory(StoreInst *SI, const TaintState &Taint, 
                                     AliasContext *aliasCtx){

    Value *StorePtr = SI->getPointerOperand();
    Value *StoredVal = SI->getValueOperand();

    Value *storeBase = getBasePointer(StorePtr);
    Value *taintBase = getBasePointer(Taint.TaintedValue);
    if (AllocaInst *AI = dyn_cast<AllocaInst>(storeBase)){
        Type *allocatedType = AI->getAllocatedType();
        if (allocatedType->isPointerTy()){
            if (isa<Constant>(StoredVal)) {
                errs() << "      Store to pointer variable with constant, not UAF\n";
                return false;
            }

            if (!IsAliased(StoredVal, Taint.TaintedValue, aliasCtx)) {
                errs() << "      Store to pointer variable with new value, not UAF\n";
                return false;
            }
        }

    }

    if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(StorePtr)){
        Value *gepBase = GEP->getPointerOperand();
        if (IsFieldAccessMatching(gepBase, Taint, aliasCtx)) {
            errs() << "      Store through GEP of freed pointer, UAF detected\n";
            return true;
        }
    }

    if (IsFieldAccessMatching(StorePtr, Taint, aliasCtx)){
        Type *storePtrType = StorePtr->getType();
        if (storePtrType->isPointerTy()) {
            Type *pointeeType = storePtrType->getPointerElementType();
            if (pointeeType->isPointerTy()){
                if (Taint.FieldPath.empty()) {
                    errs() << "      Store to pointer variable (T**), allowing\n";
                    return false;
                }
            }
        }
        errs() << "      Store matches freed memory, UAF detected\n";
        return true;
    }
    return false;
}

//over
bool TaintPass::IsFieldAccessMatching(Value *AccessPtr, const TaintState &Taint, 
                                      AliasContext *aliasCtx){
    if (!AccessPtr || !Taint.TaintedValue || !aliasCtx) return false;
    vector<int> accessPath = extractFieldPathFromValue(AccessPtr);
    Value *accessBase = getBasePointer(AccessPtr);
    Value *taintBase = getBasePointer(Taint.TaintedValue);
    
    if (!accessBase || !taintBase) return false;
    
    if (!IsAliased(accessBase, taintBase, aliasCtx)) {
        return false;
    }

    if (Taint.FieldPath.empty()) {
        return true;
    }
    bool overlap = fieldPathsOverlap(accessPath, Taint.FieldPath);
    return overlap;
}



//overs
void TaintPass::CheckNPD(Instruction *I, Value *Ptr, const TaintState &Taint, AliasContext *aliasCtx){
    if (IsAliased(Ptr, Taint.TaintedValue, aliasCtx)){
        bool isSafeRead = (!Taint.FieldPath.empty() && Taint.FieldPath.back() == -1);
        
        if (!isSafeRead) {
            ReportUAFForFreePoint("NPD", I, Taint);
        }
    }
}

void TaintPass::ReportUAFForFreePoint(const std::string &UseType, Instruction *UseInst, 
                                     const TaintState &Taint){

    if (!CurrentFreePoint) return;
    const FreePointInfo &FreePoint = *CurrentFreePoint;
    if (CurrentFreePointUAFFound) return;
    CurrentFreePointUAFFound = true;

    errs() << "\n================================================================================\n";
    errs() << "                       [BUG REPORT] " 
           << (CurrentMode == MODE_NPD ? "Null Pointer Dereference" : "Use-After-Free") 
           << " Detected                     \n";
    errs() << "================================================================================\n";
    
    // 1. WHAT
    errs() << "  Vulnerability Type : " << UseType << "\n";

    std::vector<std::string> flow;
    std::vector<int> dirs; // -1: Up (Ret), 1: Down (Call)

    if (FreePoint.ContainingFunc) {
        flow.push_back(FreePoint.ContainingFunc->getName().str());
    } else {
        flow.push_back("unknown");
    }


}

//over
bool TaintPass::IsAliased(Value *V1, Value *V2, AliasContext *aliasCtx){
    if (V1 == V2) return true;
    if (!V1 || !V2 || !aliasCtx) return false;

    if (V1->getValueID() > Value::InstructionVal + 100) return false; // Simple sanity
    if (V2->getValueID() > Value::InstructionVal + 100) return false; 


    AliasNode *N1 = getNode(V1, aliasCtx);
    AliasNode *N2 = getNode(V2, aliasCtx);
    
    if (N1 && N2 && N1 == N2) return true;

    if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(V1)) {
        if (GEP->getPointerOperand() == V2) return true;
    }
    if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(V2)) {
        if (GEP->getPointerOperand() == V1) return true;
    }
    if (BitCastInst *BC = dyn_cast<BitCastInst>(V1)) {
        if (BC->getOperand(0) == V2) return true;
    }
    if (BitCastInst *BC = dyn_cast<BitCastInst>(V2)) {
        if (BC->getOperand(0) == V1) return true;
    }
    
    return false;
}



//over
AliasContext* TaintPass::GetOrBuildFunctionAlias(Function *F) {
    // Use the ReleaseWrapperAnalyzer's helper to access/build the alias context
    return RWAnalyzer.GetOrBuildFunctionAlias(F);
}

//over
vector<int> TaintPass::ExtractFieldPathFromFreePoint(const FreePointInfo &FreePoint){
    if (!FreePoint.FieldPath.empty()) {
        return FreePoint.FieldPath;
    }
    return extractFieldPathFromValue(FreePoint.FreedPointer);
}


//over
bool TaintPass::InterproceduralErrorAnalysis(Function *F){
    std::set<CallInst*> ErrorReturnCalls;
    std::map<CallInst*, Value*> ErrorReturnVars;

    for (auto &BB : *F) {
        for (auto &I : BB) {

            if (CallInst *CI = dyn_cast<CallInst>(&I)){
                Function *Callee = CI->getCalledFunction();
                if (Callee && Ctx->ErrorReturnFuncs.count(Callee)) {
                    ErrorReturnCalls.insert(CI);
                    ErrorReturnVars[CI] = CI;
                    continue;
                }
                if (!Callee) {
                    auto Callees = Ctx->Callees.find(CI);
                    if (Callees != Ctx->Callees.end()) {
                        for (Function *PotentialCallee : Callees->second) {
                            if (Ctx->ErrorReturnFuncs.count(PotentialCallee)) {
                                ErrorReturnCalls.insert(CI);
                                ErrorReturnVars[CI] = CI;
                                break;
                            }
                        }
                    }
                }
            }
        
        }
    }

    if (ErrorReturnCalls.empty()) {
        return false;
    }
    errs() << "Found " << ErrorReturnCalls.size() << " calls to error-returning functions in " 
        << F->getName() << ", running interprocedural taint analysis...\n";
    std::set<ReturnInst*> SinkReturns;
    std::set<ReturnInst*> SinkReturns;
    for (auto &BB : *F) {
        for (auto &I : BB) {
            if (ReturnInst *RI = dyn_cast<ReturnInst>(&I)) {
                SinkReturns.insert(RI);
            }
        }
    }

    std::set<Value*> TaintedValues;
    std::set<ReturnInst*> TaintedReturns;

    std::queue<Value*> WorkList;
    for (auto &Entry : ErrorReturnVars) {
        Value *ErrorRetVal = Entry.second;
        TaintedValues.insert(ErrorRetVal);
        WorkList.push(ErrorRetVal);
    }

    while (!WorkList.empty()){
        Value *TaintedValue = WorkList.front();
        WorkList.pop();

        for (User *U : TaintedValue->users()){
            if (Instruction *I = dyn_cast<Instruction>(U)){
                if (BasicBlock *B = I->getParent())
                    if (B->getParent() != F) continue;

                if (TaintedValues.count(I)) continue;
                bool NewTaint = false;

                if (LoadInst *LI = dyn_cast<LoadInst>(I)) {
                    if (LI->getPointerOperand() == TaintedValue) {
                        NewTaint = true;
                    }
                } 
                else if(StoreInst *SI = dyn_cast<StoreInst>(I)){
                    if (SI->getValueOperand() == TaintedValue) {
                        Value *Ptr = SI->getPointerOperand();
                        if (!TaintedValues.count(Ptr)) {
                            TaintedValues.insert(Ptr);
                            WorkList.push(Ptr);
                        }
                    }
                }
                else if(CastInst *CI = dyn_cast<CastInst>(I)){
                    NewTaint = true;
                }
                else if (PHINode *PHI = dyn_cast<PHINode>(I)){
                    for (unsigned i = 0; i < PHI->getNumIncomingValues(); i++) {
                        if (PHI->getIncomingValue(i) == TaintedValue) {
                            NewTaint = true;
                            break;
                        }
                    }
                }
                else if(GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(I)){
                    if (GEP->getPointerOperand() == TaintedValue) {
                        NewTaint = true;
                    }
                }
                else if(CallInst *CallI = dyn_cast<CallInst>(I)){
                    for (unsigned i = 0; i < CallI->arg_size(); i++) {
                        if (CallI->getArgOperand(i) == TaintedValue) {
                            if (!CallI->getType()->isVoidTy()) {
                                NewTaint = true;
                            }
                            break;
                        }
                    }
                }
                else if (BinaryOperator *BinOp = dyn_cast<BinaryOperator>(I)){
                    if (BinOp->getOperand(0) == TaintedValue || 
                        BinOp->getOperand(1) == TaintedValue) {
                        NewTaint = true;
                    }
                }
                else if (ReturnInst *RI = dyn_cast<ReturnInst>(I)) {
                    Value *RetVal = RI->getReturnValue();
                    if (RetVal == TaintedValue) {
                        TaintedReturns.insert(RI);
                    }
                }
                else {
                    for (Use &Op : I->operands()) {
                        if (Op.get() == TaintedValue) {
                            NewTaint = true;
                            break;
                        }
                    }
                }

                if (NewTaint) {
                    TaintedValues.insert(I);
                    WorkList.push(I);
                    
                    if (ReturnInst *RI = dyn_cast<ReturnInst>(I)) {
                        Value *RetVal = RI->getReturnValue();
                        if (RetVal && TaintedValues.count(RetVal)) {
                            TaintedReturns.insert(RI);
                        }
                    }
                }
            }
        }

    }
    bool IsErrorPropagatingFunc = !TaintedReturns.empty();
    
    if (IsErrorPropagatingFunc) {
        errs() << "\nFunction " << F->getName() << " identified as an interprocedural error-propagating function\n";
        Ctx->ErrorReturnFuncs.insert(F);
        return true;
    }
    return false;
}

bool TaintPass::doFinalization(Module *M){
    RWAnalyzer.Result.clear();

    AllFreePoints.clear();
    ErrorHandlingBlocks.clear();
    DerefAnalyzer.Result.clear();
    
    return false;
}
bool TaintPass::runOnModule(Module *M) {
    return false;
}