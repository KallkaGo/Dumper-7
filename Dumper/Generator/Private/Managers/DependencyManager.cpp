#include <vector>
#include "GenerationRun.h"
#include "Managers/DependencyManager.h"

#include <stdexcept>

DependencyManager::DependencyManager(int32 ObjectToTrack)
{
	AllDependencies.try_emplace(ObjectToTrack, IndexDependencyInfo{ });
}

void DependencyManager::SetExists(const int32 DepedantIdx)
{
	if (AllDependencies.try_emplace(DepedantIdx).second) Validated = false;
}

void DependencyManager::AddDependency(const int32 DepedantIdx, int32 DependencyIndex)
{
	if (AllDependencies[DepedantIdx].DependencyIndices.insert(DependencyIndex).second) Validated = false;
}

void DependencyManager::SetDependencies(const int32 DepedantIdx, std::unordered_set<int32>&& Dependencies)
{
	auto [It, Added] = AllDependencies.try_emplace(DepedantIdx);
	if (Added || It->second.DependencyIndices != Dependencies)
	{
		It->second.DependencyIndices = std::move(Dependencies);
		Validated = false;
	}
}

size_t DependencyManager::GetNumEntries() const
{
	return AllDependencies.size();
}

void DependencyManager::Validate() const
{
	if (Validated) return;
	// A parent may be registered later than its children. Check only the finished graph.
	for (const auto& [Index, Node] : AllDependencies)
	{
		for (int32 Required : Node.DependencyIndices)
		{
			if (!AllDependencies.contains(Required))
				throw GenerationRun::Failure(std::format("Missing dependency #{} required by #{}", Required, Index));
		}
	}
	Validated = true;
}

void DependencyManager::VisitIndexAndDependencies(int32 Index, const OnVisitCallbackType& Callback, int32 From) const
{
	const auto It = AllDependencies.find(Index);
	if (It == AllDependencies.end())
		throw GenerationRun::Failure(std::format("Missing dependency #{} required by #{}", Index, From));

	auto& [IterationHitCounter, Dependencies] = It->second;

	if (IterationHitCounter >= CurrentIterationHitCount)
		return;

	IterationHitCounter = CurrentIterationHitCount;

	for (int32 Dependency : Dependencies)
	{
		VisitIndexAndDependencies(Dependency, Callback, Index);
	}

	Callback(Index);
}

void DependencyManager::VisitIndexAndDependenciesWithCallback(int32 Index, OnVisitCallbackType Callback) const
{
	std::vector<int32> Order;
	++CurrentIterationHitCount;
	VisitIndexAndDependencies(Index, [&](int32 Node) { Order.push_back(Node); }, Index);
	for (int32 Node : Order) Callback(Node);
}

void DependencyManager::VisitAllNodesWithCallback(OnVisitCallbackType Callback) const
{
	Validate();
	CurrentIterationHitCount++;

	for (const auto& [Index, DependencyInfo] : AllDependencies)
	{
		VisitIndexAndDependencies(Index, Callback, Index);
	}
}
